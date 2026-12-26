-- TMS #230: replace the command/lease/journal queue with server-addressed
-- requests. Requests are simple DB rows addressed to one agent. The agent
-- polls authorized config, marks pending requests active, executes them
-- sequentially and reports terminal results. No lease, renewal or command
-- delivery graph exists. Existing active/terminal command rows and their
-- event history are preserved and coalesced to one pending request per
-- agent and kind.
CREATE TABLE mirv_agent.requests (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid NOT NULL,
 agent_id uuid NOT NULL,
 kind text NOT NULL CHECK(kind IN ('inventory','config','diagnostics','update')),
 reason text NOT NULL DEFAULT 'manual' CHECK(reason IN ('enroll','schedule','manual','bulk')),
 payload jsonb NOT NULL DEFAULT '{}'::jsonb CHECK(jsonb_typeof(payload)='object' AND octet_length(payload::text)<=65536),
 state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','running','succeeded','failed','canceled')),
 requested_by uuid REFERENCES mirv.users(id),
 batch_id uuid,
 schedule_id uuid REFERENCES mirv_agent.schedules(id) ON DELETE SET NULL,
 scheduled_for timestamptz,
 result jsonb CHECK(result IS NULL OR octet_length(result::text)<=65536),
 error_code text CHECK(error_code IS NULL OR length(error_code)<=64),
 error_message text CHECK(error_message IS NULL OR length(error_message)<=512),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 version integer NOT NULL DEFAULT 1 CHECK(version>0),
 UNIQUE(org_id,id),
 FOREIGN KEY(org_id,agent_id) REFERENCES mirv_agent.agents(org_id,id)
);
CREATE INDEX agent_requests_agent ON mirv_agent.requests(org_id,agent_id,state,created_at,id);
CREATE INDEX agent_requests_org ON mirv_agent.requests(org_id,state,created_at DESC,id);
CREATE UNIQUE INDEX agent_requests_schedule_unique ON mirv_agent.requests(agent_id,schedule_id,scheduled_for) WHERE schedule_id IS NOT NULL AND scheduled_for IS NOT NULL;
CREATE INDEX agent_requests_active_schedule ON mirv_agent.requests(agent_id)
 WHERE kind='inventory' AND reason='schedule' AND state IN ('pending','running');
CREATE TABLE mirv_agent.request_events (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid NOT NULL,
 agent_id uuid NOT NULL,
 request_id uuid NOT NULL,
 from_state text,
 to_state text NOT NULL,
 actor_type text NOT NULL CHECK(actor_type IN ('user','agent','system','mcp')),
 actor_id uuid,
 details jsonb NOT NULL DEFAULT '{}'::jsonb CHECK(jsonb_typeof(details)='object'),
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(org_id,request_id) REFERENCES mirv_agent.requests(org_id,id)
);
CREATE INDEX agent_request_events_request ON mirv_agent.request_events(request_id,occurred_at,id);
ALTER TABLE mirv_agent.requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.requests FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_requests_deny ON mirv_agent.requests USING(false) WITH CHECK(false);
ALTER TABLE mirv_agent.request_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.request_events FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_request_events_deny ON mirv_agent.request_events USING(false) WITH CHECK(false);
REVOKE ALL ON ALL TABLES IN SCHEMA mirv_agent FROM PUBLIC,mirv_runtime;

-- Preserve existing command rows, mapping old queue/lease states onto the
-- simple request states. Active commands that were not yet terminal become
-- pending and are redelivered by the next poll; running commands stay running
-- until a result is reported. Multiple pending requests for the same agent
-- and kind coalesce to the latest one.
WITH mapped AS (
 SELECT c.*,
  CASE
   WHEN c.cancel_requested AND c.state IN ('queued','delivered','accepted','running') THEN 'canceled'
   WHEN c.state='queued' THEN 'pending'
   WHEN c.state IN ('delivered','accepted') THEN 'pending'
   WHEN c.state='running' THEN 'running'
   WHEN c.state IN ('succeeded','failed','canceled') THEN c.state
   ELSE 'canceled'
  END AS new_state
 FROM mirv_agent.commands c
),
ranked AS (
 SELECT m.*,
  CASE WHEN m.new_state='pending' THEN
   row_number() OVER (PARTITION BY m.new_state,m.agent_id,m.kind ORDER BY m.created_at DESC,m.id DESC)
  END AS pending_rank
 FROM mapped m
)
INSERT INTO mirv_agent.requests(id,org_id,agent_id,kind,reason,payload,state,requested_by,batch_id,schedule_id,scheduled_for,result,error_code,error_message,created_at,updated_at,version)
SELECT m.id,m.org_id,m.agent_id,m.kind,m.reason,m.payload,
 CASE WHEN m.new_state='pending' AND m.pending_rank>1 THEN 'canceled' ELSE m.new_state END,
 m.requested_by,m.batch_id,m.schedule_id,m.scheduled_for,m.result,m.error_code,m.error_message,m.created_at,m.updated_at,m.version
FROM ranked m;
INSERT INTO mirv_agent.request_events(id,org_id,agent_id,request_id,from_state,to_state,actor_type,actor_id,details,occurred_at)
SELECT e.id,e.org_id,e.agent_id,e.command_id,
 CASE e.from_state
  WHEN 'queued' THEN 'pending'
  WHEN 'delivered' THEN 'running'
  WHEN 'accepted' THEN 'running'
  WHEN 'running' THEN 'running'
  WHEN 'succeeded' THEN 'succeeded'
  WHEN 'failed' THEN 'failed'
  WHEN 'canceled' THEN 'canceled'
  WHEN 'expired' THEN 'canceled'
  WHEN 'superseded' THEN 'canceled'
  ELSE NULL END,
 CASE e.to_state
  WHEN 'queued' THEN 'pending'
  WHEN 'delivered' THEN 'running'
  WHEN 'accepted' THEN 'running'
  WHEN 'running' THEN 'running'
  WHEN 'succeeded' THEN 'succeeded'
  WHEN 'failed' THEN 'failed'
  WHEN 'canceled' THEN 'canceled'
  WHEN 'expired' THEN 'canceled'
  WHEN 'superseded' THEN 'canceled'
  ELSE e.to_state END,
 e.actor_type,e.actor_id,e.details,e.occurred_at
FROM mirv_agent.command_events e;
INSERT INTO mirv_agent.request_events(org_id,agent_id,request_id,from_state,to_state,actor_type,details)
SELECT r.org_id,r.agent_id,r.id,
 CASE WHEN c.state='running' THEN 'running' ELSE 'pending' END,
 'canceled','system',
 jsonb_build_object('reason',CASE WHEN c.cancel_requested THEN 'cancel_requested' ELSE 'coalesced' END)
FROM mirv_agent.requests r
JOIN mirv_agent.commands c ON c.id=r.id
WHERE r.state='canceled' AND c.state IN ('queued','delivered','accepted','running');
DROP FUNCTION IF EXISTS mirv_agent.command_lease_check(uuid,uuid,uuid,text,boolean);
DROP FUNCTION IF EXISTS mirv_agent.command_lease_check_renewal(uuid,uuid,uuid,text);
DROP FUNCTION IF EXISTS mirv_agent.command_ack(bytea,uuid,text,boolean,text);
DROP FUNCTION IF EXISTS mirv_agent.command_status(bytea,uuid,text,text,jsonb);
DROP FUNCTION IF EXISTS mirv_agent.command_result_valid(text,jsonb);
DROP FUNCTION IF EXISTS mirv_agent.command_result(bytea,uuid,text,text,jsonb,text,text);
DROP FUNCTION IF EXISTS mirv_agent.command_json(uuid);
DROP FUNCTION IF EXISTS mirv_agent.command_payload_valid(text,jsonb);
DROP FUNCTION IF EXISTS mirv_agent.commands_list(bytea,uuid,uuid,text,text,integer);
DROP FUNCTION IF EXISTS mirv_agent.command_detail(bytea,uuid);
DROP FUNCTION IF EXISTS mirv_agent.command_create(bytea,uuid,text,text,jsonb,text);
DROP FUNCTION IF EXISTS mirv_agent.command_cancel(bytea,uuid,text);
DROP FUNCTION IF EXISTS mirv_agent.commands_bulk(bytea,uuid,uuid[],text,text,jsonb,integer,timestamptz,text);
DROP FUNCTION IF EXISTS mirv_agent.commands_cancel_bulk(bytea,uuid[],text);
DROP FUNCTION IF EXISTS mirv_agent.new_command(uuid,uuid,text,text,jsonb,uuid,uuid,uuid,timestamptz,timestamptz,timestamptz);
CREATE FUNCTION mirv_agent.request_json(p_id uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT jsonb_build_object('id',r.id,'request_id',r.id,'org_id',r.org_id,'agent_id',r.agent_id,'kind',r.kind,'reason',r.reason,
  'payload',r.payload,'state',r.state,'requested_by',r.requested_by,'batch_id',r.batch_id,'schedule_id',r.schedule_id,
  'scheduled_for',r.scheduled_for,'result',r.result,'error_code',r.error_code,'error_message',r.error_message,
  'created_at',r.created_at,'updated_at',r.updated_at,'version',r.version)
 FROM mirv_agent.requests r WHERE r.id=p_id
$$;
CREATE FUNCTION mirv_agent.request_payload_valid(p_kind text,p_payload jsonb) RETURNS boolean
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT CASE
  WHEN p_payload IS NULL OR jsonb_typeof(p_payload)<>'object' OR octet_length(p_payload::text)>65536 THEN false
  WHEN p_kind IN ('inventory','config') THEN p_payload='{}'::jsonb
  WHEN p_kind='diagnostics' THEN NOT EXISTS(SELECT 1 FROM jsonb_object_keys(p_payload) k WHERE k<>'checks')
   AND (NOT p_payload ? 'checks' OR (jsonb_typeof(p_payload->'checks')='array' AND jsonb_array_length(p_payload->'checks') BETWEEN 1 AND 5
    AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements_text(p_payload->'checks') c WHERE c NOT IN ('version','config_hash','server_reachable','queue_size','last_errors'))))
  WHEN p_kind='update' THEN NOT EXISTS(SELECT 1 FROM jsonb_object_keys(p_payload) k WHERE k NOT IN ('version','artifact','os','arch','sha256','size','min_version','key_id','signature'))
   AND p_payload ?& ARRAY['version','artifact','os','arch','sha256','size','min_version','key_id','signature']
   AND jsonb_typeof(p_payload->'size')='number' AND (p_payload->>'size') ~ '^[0-9]{1,12}$' AND (p_payload->>'size')::bigint BETWEEN 1 AND 134217728
   AND (p_payload->>'sha256') ~ '^[0-9a-f]{64}$'
   AND length(coalesce(p_payload->>'version','')) BETWEEN 1 AND 64 AND length(coalesce(p_payload->>'artifact','')) BETWEEN 1 AND 255
   AND length(coalesce(p_payload->>'os','')) BETWEEN 1 AND 64 AND length(coalesce(p_payload->>'arch','')) BETWEEN 1 AND 64
   AND length(coalesce(p_payload->>'min_version','')) BETWEEN 1 AND 64 AND length(coalesce(p_payload->>'key_id','')) BETWEEN 1 AND 128
   AND length(coalesce(p_payload->>'signature','')) BETWEEN 1 AND 1024
  ELSE false END
$$;
CREATE FUNCTION mirv_agent.request_result_valid(p_kind text,p_result jsonb) RETURNS boolean
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT CASE
  WHEN p_result IS NULL OR jsonb_typeof(p_result)<>'object' THEN false
  WHEN p_kind='inventory' THEN
   p_result ?& ARRAY['sample_id','snapshot_status']
   AND NOT EXISTS(SELECT 1 FROM jsonb_object_keys(p_result) k WHERE k NOT IN ('sample_id','snapshot_status'))
   AND jsonb_typeof(p_result->'sample_id')='string' AND (p_result->>'sample_id') ~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
   AND jsonb_typeof(p_result->'snapshot_status')='string' AND (p_result->>'snapshot_status') IN ('accepted','duplicate')
  WHEN p_kind='config' THEN
   p_result ? 'config_revision' AND NOT EXISTS(SELECT 1 FROM jsonb_object_keys(p_result) k WHERE k<>'config_revision')
   AND jsonb_typeof(p_result->'config_revision')='number' AND (p_result->>'config_revision') ~ '^[0-9]{1,10}$'
   AND (p_result->>'config_revision')::bigint BETWEEN 1 AND 2147483647
  WHEN p_kind='diagnostics' THEN
   NOT EXISTS(SELECT 1 FROM jsonb_object_keys(p_result) k WHERE k NOT IN ('agent_version','config_hash','server_reachable','queue_size','last_errors'))
   AND (NOT p_result ? 'agent_version' OR (jsonb_typeof(p_result->'agent_version')='string' AND length(p_result->>'agent_version') BETWEEN 1 AND 64))
   AND (NOT p_result ? 'config_hash' OR (jsonb_typeof(p_result->'config_hash')='string' AND length(p_result->>'config_hash')<=128))
   AND (NOT p_result ? 'server_reachable' OR jsonb_typeof(p_result->'server_reachable')='boolean')
   AND (NOT p_result ? 'queue_size' OR (jsonb_typeof(p_result->'queue_size')='number' AND (p_result->>'queue_size') ~ '^[0-9]{1,7}$' AND (p_result->>'queue_size')::int<=1000000))
   AND (NOT p_result ? 'last_errors' OR (jsonb_typeof(p_result->'last_errors')='array' AND jsonb_array_length(p_result->'last_errors')<=100
    AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p_result->'last_errors') e WHERE jsonb_typeof(e)<>'object'
     OR EXISTS(SELECT 1 FROM jsonb_object_keys(e) k WHERE k NOT IN ('at','code','message_redacted'))
     OR NOT e ?& ARRAY['at','code','message_redacted']
     OR jsonb_typeof(e->'at')<>'string' OR (e->>'at') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$'
     OR jsonb_typeof(e->'code')<>'string' OR (e->>'code') !~ '^[a-z0-9_.-]{1,64}$'
     OR jsonb_typeof(e->'message_redacted')<>'string' OR length(e->>'message_redacted') NOT BETWEEN 1 AND 512)))
  WHEN p_kind='update' THEN
   p_result ?& ARRAY['version','outcome'] AND NOT EXISTS(SELECT 1 FROM jsonb_object_keys(p_result) k WHERE k NOT IN ('version','outcome','detail_code'))
   AND jsonb_typeof(p_result->'version')='string' AND length(p_result->>'version') BETWEEN 1 AND 64
   AND jsonb_typeof(p_result->'outcome')='string' AND (p_result->>'outcome') IN ('succeeded','rolled_back','failed')
   AND (NOT p_result ? 'detail_code' OR (jsonb_typeof(p_result->'detail_code')='string' AND (p_result->>'detail_code') ~ '^[a-z0-9_.-]{1,64}$'))
  ELSE false END
$$;
CREATE FUNCTION mirv_agent.new_request(p_org uuid,p_agent uuid,p_kind text,p_reason text,p_payload jsonb,p_requested_by uuid,p_batch uuid,p_schedule uuid,p_scheduled timestamptz)
 RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE rid uuid; r record; now_ts timestamptz:=clock_timestamp();
 BEGIN
 -- At most one pending request per agent and kind: a newer pending request
 -- supersedes older pending ones, while a running request is never touched.
 FOR r IN SELECT id FROM mirv_agent.requests WHERE org_id=p_org AND agent_id=p_agent AND kind=p_kind AND state='pending' ORDER BY id FOR UPDATE LOOP
  UPDATE mirv_agent.requests SET state='canceled',version=version+1,updated_at=now_ts WHERE id=r.id;
  INSERT INTO mirv_agent.request_events(org_id,agent_id,request_id,from_state,to_state,actor_type,actor_id,details)
  VALUES(p_org,p_agent,r.id,'pending','canceled','system',NULL,jsonb_build_object('reason','coalesced'));
 END LOOP;
 INSERT INTO mirv_agent.requests(org_id,agent_id,kind,reason,payload,requested_by,batch_id,schedule_id,scheduled_for)
 VALUES(p_org,p_agent,p_kind,p_reason,coalesce(p_payload,'{}'::jsonb),p_requested_by,p_batch,p_schedule,p_scheduled)
 RETURNING id INTO rid;
 INSERT INTO mirv_agent.request_events(org_id,agent_id,request_id,from_state,to_state,actor_type,actor_id,details)
 VALUES(p_org,p_agent,rid,NULL,'pending',CASE WHEN p_requested_by IS NOT NULL THEN 'user' ELSE 'system' END,p_requested_by,
  jsonb_build_object('kind',p_kind,'reason',p_reason));
 RETURN rid;
 END
$$;
CREATE FUNCTION mirv_agent.request_result(p_digest bytea,p_id uuid,p_state text,p_result jsonb,p_error_code text,p_error_message text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE ar record; r mirv_agent.requests%ROWTYPE; now_ts timestamptz:=clock_timestamp();
  v_state text; v_error_code text; v_error_message text;
 BEGIN
 SELECT * INTO ar FROM mirv_agent.agent_auth(p_digest);
 IF NOT FOUND THEN RAISE EXCEPTION 'invalid credential' USING ERRCODE='M0031'; END IF;
 IF ar.org_archived THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 IF p_id IS NULL OR p_state IS NULL OR p_state NOT IN ('succeeded','failed','canceled')
  OR (p_result IS NOT NULL AND (jsonb_typeof(p_result)<>'object' OR octet_length(p_result::text)>65536))
  OR length(coalesce(p_error_code,''))>64 OR (coalesce(p_error_code,'')<>'' AND p_error_code !~ '^[a-z0-9_.-]{1,64}$')
  OR length(coalesce(p_error_message,''))>512
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 PERFORM mirv_agent.agent_touch(p_digest);
 SELECT * INTO r FROM mirv_agent.requests WHERE id=p_id AND org_id=ar.org_id AND agent_id=ar.agent_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF p_state='succeeded' AND NOT mirv_agent.request_result_valid(r.kind,p_result)
 THEN RAISE EXCEPTION 'invalid request result' USING ERRCODE='22023'; END IF;
 v_state:=p_state;
 v_error_code:=nullif(p_error_code,'');
 v_error_message:=nullif(p_error_message,'');
 -- An update request is successful only when the agent reports a succeeded
 -- outcome for the addressed target version. The actual version is compared
 -- server-side; a mismatched or failed outcome becomes terminal failed so a
 -- fresh request may retry it without automatic retry loops.
 IF p_state='succeeded' AND r.kind='update' THEN
  IF p_result->>'outcome'<>'succeeded' THEN
   v_state:='failed';
   v_error_code:=coalesce(nullif(p_result->>'detail_code',''),'update_failed');
   v_error_message:=NULL;
  ELSIF p_result->>'version' IS DISTINCT FROM r.payload->>'version' THEN
   v_state:='failed';
   v_error_code:='version_mismatch';
   v_error_message:=NULL;
  END IF;
 END IF;
 IF r.state IN ('succeeded','failed','canceled') THEN
  IF r.state=v_state AND r.result IS NOT DISTINCT FROM p_result
   AND r.error_code IS NOT DISTINCT FROM v_error_code AND r.error_message IS NOT DISTINCT FROM v_error_message
  THEN RETURN jsonb_build_object('request_id',r.id,'state',r.state,'replayed',true);
  END IF;
  -- A server-canceled request ignores late agent results; the cancellation
  -- remains authoritative and the response is an idempotent replay.
  IF r.state='canceled' THEN RETURN jsonb_build_object('request_id',r.id,'state','canceled','replayed',true); END IF;
  RAISE EXCEPTION 'result conflict' USING ERRCODE='M0035';
 END IF;
 IF r.state<>'running' THEN RAISE EXCEPTION 'request not active' USING ERRCODE='M0014'; END IF;
 UPDATE mirv_agent.requests SET state=v_state,result=p_result,error_code=v_error_code,error_message=v_error_message,
  version=version+1,updated_at=now_ts WHERE id=r.id;
 INSERT INTO mirv_agent.request_events(org_id,agent_id,request_id,from_state,to_state,actor_type,actor_id,details)
 VALUES(ar.org_id,ar.agent_id,r.id,r.state,v_state,'agent',ar.agent_id,jsonb_build_object('error_code',v_error_code));
 PERFORM mirv_agent.record_event(ar.org_id,ar.agent_id,'agent',ar.agent_id,'request.result.'||v_state,'agent_request',r.id,jsonb_build_object('kind',r.kind,'error_code',v_error_code));
 PERFORM mirv_agent.record_audit(ar.org_id,'agent',ar.agent_id,'request.result.'||v_state,'agent_request',r.id,jsonb_build_object('kind',r.kind,'error_code',v_error_code));
 RETURN jsonb_build_object('request_id',r.id,'state',v_state,'replayed',false);
 END
$$;
CREATE FUNCTION mirv_agent.requests_list(p_token bytea,p_org uuid,p_agent uuid,p_state text,p_kind text,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_state IS NULL OR p_state NOT IN ('','pending','running','succeeded','failed','canceled')
  OR p_kind IS NULL OR p_kind NOT IN ('','inventory','config','diagnostics','update')
  OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(mirv_agent.request_json(r.id) ORDER BY r.created_at DESC,r.id),'[]'::jsonb) FROM (
  SELECT r.id,r.created_at FROM mirv_agent.requests r
  WHERE (p_org IS NULL OR r.org_id=p_org) AND (p_agent IS NULL OR r.agent_id=p_agent)
   AND mirv_dir.org_role(actor,r.org_id) IS NOT NULL
   AND (p_state='' OR r.state=p_state) AND (p_kind='' OR r.kind=p_kind)
  ORDER BY r.created_at DESC,r.id LIMIT 100 OFFSET p_offset) r);
 END
$$;
CREATE FUNCTION mirv_agent.request_detail(p_token bytea,p_id uuid)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; r mirv_agent.requests%ROWTYPE;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR p_id IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO r FROM mirv_agent.requests WHERE id=p_id;
 IF NOT FOUND OR mirv_dir.org_role(actor,r.org_id) IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 RETURN mirv_agent.request_json(r.id)||jsonb_build_object('events',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',e.id,'from_state',e.from_state,'to_state',e.to_state,'actor_type',e.actor_type,'actor_id',e.actor_id,'details',e.details,'occurred_at',e.occurred_at) ORDER BY e.occurred_at,e.id),'[]'::jsonb) FROM mirv_agent.request_events e WHERE e.org_id=r.org_id AND e.request_id=r.id));
 END
$$;
CREATE FUNCTION mirv_agent.request_create(p_token bytea,p_agent uuid,p_kind text,p_reason text,p_payload jsonb,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_agent.agents%ROWTYPE; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; rid uuid; archived timestamptz;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_agent IS NULL OR p_kind IS NULL OR p_kind NOT IN ('inventory','config','diagnostics','update')
  OR p_reason IS NULL OR p_reason NOT IN ('manual','bulk') OR NOT mirv_agent.request_payload_valid(p_kind,coalesce(p_payload,'{}'::jsonb))
  OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO a FROM mirv_agent.agents WHERE id=p_agent;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,a.org_id);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 SELECT archived_at INTO archived FROM mirv.organizations WHERE id=a.org_id;
 IF archived IS NOT NULL THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 IF a.archived_at IS NOT NULL OR a.revoked_at IS NOT NULL THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 IF p_kind='update' THEN
  IF NOT coalesce((a.capabilities ? 'self_update_v1'),false) OR p_payload->>'os'<>a.os OR p_payload->>'arch'<>a.arch
   OR NOT EXISTS(SELECT 1 FROM mirv_agent.artifact_releases r WHERE r.version=p_payload->>'version' AND r.artifact=p_payload->>'artifact'
    AND r.os=p_payload->>'os' AND r.arch=p_payload->>'arch' AND encode(r.sha256,'hex')=p_payload->>'sha256' AND r.size_bytes=(p_payload->>'size')::bigint
    AND r.min_version=p_payload->>'min_version' AND r.key_id=p_payload->>'key_id' AND r.signature=p_payload->>'signature')
  THEN RAISE EXCEPTION 'invalid update request' USING ERRCODE='M0014'; END IF;
 END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.request.create',p_agent,p_kind,p_reason,coalesce(p_payload,'{}'::jsonb))::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.request.create' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF p_kind='update' AND EXISTS(SELECT 1 FROM mirv_agent.requests r WHERE r.org_id=a.org_id AND r.agent_id=a.id AND r.kind='update' AND r.state='running')
 THEN RAISE EXCEPTION 'update already running' USING ERRCODE='M0014'; END IF;
 IF (SELECT count(*) FROM mirv_agent.requests r WHERE r.org_id=a.org_id AND r.agent_id=a.id AND r.state IN ('pending','running'))>=50
 THEN RAISE EXCEPTION 'request limit' USING ERRCODE='M0014'; END IF;
 rid:=mirv_agent.new_request(a.org_id,a.id,p_kind,p_reason,coalesce(p_payload,'{}'::jsonb),actor,NULL,NULL,NULL);
 result:=mirv_agent.request_json(rid);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,a.org_id,'agent.request.create',p_key,fp,result);
 PERFORM mirv_agent.record_audit(a.org_id,'user',actor,'agent.request.create','agent_request',rid,jsonb_build_object('agent_id',a.id,'kind',p_kind));
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_agent.request_cancel(p_token bytea,p_id uuid,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; r mirv_agent.requests%ROWTYPE; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; now_ts timestamptz:=clock_timestamp();
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR p_id IS NULL OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO r FROM mirv_agent.requests WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,r.org_id);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.request.cancel',p_id)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.request.cancel' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF r.state NOT IN ('pending','running') THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 UPDATE mirv_agent.requests SET state='canceled',version=version+1,updated_at=now_ts WHERE id=p_id;
 INSERT INTO mirv_agent.request_events(org_id,agent_id,request_id,from_state,to_state,actor_type,actor_id,details)
 VALUES(r.org_id,r.agent_id,r.id,r.state,'canceled','user',actor,jsonb_build_object('reason','canceled_by_user'));
 result:=mirv_agent.request_json(p_id);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,r.org_id,'agent.request.cancel',p_key,fp,result);
 PERFORM mirv_agent.record_event(r.org_id,r.agent_id,'user',actor,'agent.request.canceled','agent_request',p_id,'{}');
 PERFORM mirv_agent.record_audit(r.org_id,'user',actor,'agent.request.cancel','agent_request',p_id,jsonb_build_object('agent_id',r.agent_id));
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_agent.requests_bulk(p_token bytea,p_org uuid,p_agents uuid[],p_kind text,p_reason text,p_payload jsonb,p_jitter integer,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; batch uuid:=gen_random_uuid();
  aid uuid; a mirv_agent.agents%ROWTYPE; rid uuid; ids uuid[]; reqs jsonb:='[]'::jsonb; now_ts timestamptz:=clock_timestamp(); jit integer; archived timestamptz;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT array_agg(distinct x ORDER BY x) INTO ids FROM unnest(p_agents) x;
 IF p_org IS NULL OR ids IS NULL OR cardinality(ids) NOT BETWEEN 1 AND 100 OR cardinality(ids)<>coalesce(cardinality(p_agents),0)
  OR p_kind IS NULL OR p_kind NOT IN ('inventory','config','diagnostics')
  OR p_reason IS NULL OR p_reason<>'bulk' OR NOT mirv_agent.request_payload_valid(p_kind,coalesce(p_payload,'{}'::jsonb))
  OR p_jitter IS NULL OR p_jitter NOT BETWEEN 0 AND 3600
  OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 role_name:=mirv_dir.org_role(actor,p_org);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT archived_at INTO archived FROM mirv.organizations WHERE id=p_org;
 IF archived IS NOT NULL THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.request.bulk',p_org,ids,p_kind,p_reason,coalesce(p_payload,'{}'::jsonb),p_jitter)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.request.bulk' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 FOREACH aid IN ARRAY ids LOOP
  SELECT * INTO a FROM mirv_agent.agents WHERE id=aid AND org_id=p_org;
  IF NOT FOUND OR a.archived_at IS NOT NULL OR a.revoked_at IS NOT NULL THEN RAISE EXCEPTION 'invalid agent' USING ERRCODE='M0010'; END IF;
  IF (SELECT count(*) FROM mirv_agent.requests r WHERE r.org_id=p_org AND r.agent_id=aid AND r.state IN ('pending','running'))>=50
  THEN RAISE EXCEPTION 'request limit' USING ERRCODE='M0014'; END IF;
  jit:=CASE WHEN p_jitter>0 THEN abs(('x'||substr(md5(aid::text||batch::text||p_key),1,8))::bit(32)::int)%(p_jitter+1) ELSE 0 END;
  rid:=mirv_agent.new_request(p_org,aid,p_kind,'bulk',coalesce(p_payload,'{}'::jsonb),actor,batch,NULL,
   CASE WHEN jit>0 THEN now_ts+make_interval(secs=>jit) ELSE NULL END);
  PERFORM mirv_agent.record_event(p_org,aid,'user',actor,'agent.request.create','agent_request',rid,jsonb_build_object('batch_id',batch,'kind',p_kind));
  reqs:=reqs||jsonb_build_array(mirv_agent.request_json(rid));
 END LOOP;
 result:=jsonb_build_object('batch_id',batch,'requests',reqs);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,p_org,'agent.request.bulk',p_key,fp,result);
 PERFORM mirv_agent.record_audit(p_org,'user',actor,'agent.request.bulk','agent_batch',batch,jsonb_build_object('kind',p_kind,'count',cardinality(ids)));
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_agent.requests_cancel_bulk(p_token bytea,p_ids uuid[],p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; rid uuid; r mirv_agent.requests%ROWTYPE; role_name text; org0 uuid; ids uuid[]; out jsonb:='[]'::jsonb; now_ts timestamptz:=clock_timestamp();
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT array_agg(distinct x ORDER BY x) INTO ids FROM unnest(p_ids) x;
 IF ids IS NULL OR cardinality(ids) NOT BETWEEN 1 AND 100 OR cardinality(ids)<>coalesce(cardinality(p_ids),0)
  OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.request.cancel_bulk',ids)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.request.cancel_bulk' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 FOREACH rid IN ARRAY ids LOOP
  SELECT * INTO r FROM mirv_agent.requests WHERE id=rid FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
  role_name:=mirv_dir.org_role(actor,r.org_id);
  IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
  IF org0 IS NULL THEN org0:=r.org_id; ELSIF org0<>r.org_id THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  IF r.state NOT IN ('pending','running') THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
  UPDATE mirv_agent.requests SET state='canceled',version=version+1,updated_at=now_ts WHERE id=rid;
  INSERT INTO mirv_agent.request_events(org_id,agent_id,request_id,from_state,to_state,actor_type,actor_id,details)
  VALUES(r.org_id,r.agent_id,r.id,r.state,'canceled','user',actor,jsonb_build_object('reason','canceled_by_user'));
  out:=out||jsonb_build_array(mirv_agent.request_json(rid));
  PERFORM mirv_agent.record_event(r.org_id,r.agent_id,'user',actor,'agent.request.canceled','agent_request',rid,'{}');
 END LOOP;
 result:=jsonb_build_object('requests',out);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,org0,'agent.request.cancel_bulk',p_key,fp,result);
 PERFORM mirv_agent.record_audit(org0,'user',actor,'agent.request.cancel_bulk','agent_batch',NULL,jsonb_build_object('count',cardinality(ids)));
 RETURN result;
 END
$$;
CREATE OR REPLACE FUNCTION mirv_agent.agent_config(p_digest bytea,p_since integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE ar record; now_ts timestamptz:=clock_timestamp(); r record; reqs jsonb:='[]'::jsonb; sched jsonb;
 BEGIN
 SELECT * INTO ar FROM mirv_agent.agent_auth(p_digest);
 IF NOT FOUND THEN RAISE EXCEPTION 'invalid credential' USING ERRCODE='M0031'; END IF;
 IF ar.org_archived THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 IF p_since IS NULL OR p_since NOT BETWEEN 0 AND 2147483647 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF NOT mirv_agent.touch_limit('agent:poll:'||encode(p_digest,'hex'),600,60) THEN RAISE EXCEPTION 'rate limited' USING ERRCODE='M0038'; END IF;
 PERFORM mirv_agent.agent_touch(p_digest);
 -- Running requests are re-returned until a result is reported. Eligible
 -- pending requests become running when delivered; future scheduled requests
 -- wait until their scheduled_for time.
 FOR r IN SELECT * FROM mirv_agent.requests WHERE org_id=ar.org_id AND agent_id=ar.agent_id
  AND (state='running' OR (state='pending' AND (scheduled_for IS NULL OR scheduled_for<=now_ts)))
  ORDER BY CASE WHEN state='running' THEN 0 ELSE 1 END, id LIMIT 20 FOR UPDATE
 LOOP
  IF r.state='pending' THEN
   UPDATE mirv_agent.requests SET state='running',version=version+1,updated_at=now_ts WHERE id=r.id;
   INSERT INTO mirv_agent.request_events(org_id,agent_id,request_id,from_state,to_state,actor_type,actor_id,details)
   VALUES(ar.org_id,ar.agent_id,r.id,'pending','running','agent',ar.agent_id,'{}');
  END IF;
  reqs:=reqs||jsonb_build_array(jsonb_build_object('request_id',r.id,'kind',r.kind,'reason',r.reason,'payload',r.payload));
 END LOOP;
 IF p_since=ar.config_revision AND jsonb_array_length(reqs)=0 THEN RETURN NULL; END IF;
 sched:=mirv_agent.effective_schedule(ar.agent_id);
 RETURN jsonb_build_object('config_revision',ar.config_revision,'server_time',now_ts,'schedule',sched,'requests',reqs,
  'limits',jsonb_build_object('poll_seconds',60,'snapshot_bytes',4194304,'result_bytes',65536));
 END
$$;
CREATE OR REPLACE FUNCTION mirv_agent.enroll(p_key_digest bytea,p_org uuid,p_dept uuid,p_loc uuid,p_hostname text,p_os text,p_arch text,p_agent_version text,p_capabilities jsonb,p_nonce text,p_credential_digest bytea)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE k mirv_agent.registration_keys%ROWTYPE; target_org uuid; target_dept uuid; target_loc uuid; book uuid; aid uuid; cid uuid; rid uuid; now_ts timestamptz:=clock_timestamp(); archived timestamptz; sched jsonb;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 IF p_key_digest IS NULL OR octet_length(p_key_digest)<>32 OR p_credential_digest IS NULL OR octet_length(p_credential_digest)<>32
  OR p_hostname IS NULL OR length(btrim(p_hostname)) NOT BETWEEN 1 AND 255 OR p_hostname ~ '[[:cntrl:]]'
  OR p_os IS NULL OR length(btrim(p_os)) NOT BETWEEN 1 AND 128 OR p_os ~ '[[:cntrl:]]'
  OR p_arch IS NULL OR p_arch !~ '^[a-z0-9_.-]{1,64}$'
  OR p_agent_version IS NULL OR length(p_agent_version) NOT BETWEEN 1 AND 64
  OR p_capabilities IS NULL OR jsonb_typeof(p_capabilities)<>'array' OR jsonb_array_length(p_capabilities)>32
  OR p_nonce IS NULL OR length(p_nonce) NOT BETWEEN 16 AND 256 OR p_nonce !~ '^[A-Za-z0-9_-]+$'
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(p_capabilities) c WHERE jsonb_typeof(c)<>'string' OR length(c #>> '{}') NOT BETWEEN 1 AND 64)
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO k FROM mirv_agent.registration_keys WHERE digest=p_key_digest FOR UPDATE;
 IF NOT FOUND OR k.revoked_at IS NOT NULL OR (k.expires_at IS NOT NULL AND k.expires_at<=now_ts)
  OR (k.max_uses IS NOT NULL AND k.used_count>=k.max_uses)
 THEN RAISE EXCEPTION 'invalid registration key' USING ERRCODE='M0036'; END IF;
 IF k.key_kind='org' THEN
  IF p_org IS NOT NULL AND p_org<>k.org_id THEN RAISE EXCEPTION 'invalid registration key' USING ERRCODE='M0036'; END IF;
  target_org:=k.org_id;
 ELSE
  IF k.org_id IS NOT NULL THEN
   IF p_org IS NOT NULL AND p_org<>k.org_id THEN RAISE EXCEPTION 'invalid registration key' USING ERRCODE='M0036'; END IF;
   target_org:=k.org_id;
  ELSE
   target_org:=p_org;
   IF target_org IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  END IF;
 END IF;
 SELECT archived_at INTO archived FROM mirv.organizations WHERE id=target_org;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF archived IS NOT NULL THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 IF k.binding_department_id IS NOT NULL AND p_dept IS NOT NULL AND p_dept<>k.binding_department_id THEN RAISE EXCEPTION 'invalid registration key' USING ERRCODE='M0036'; END IF;
 IF k.binding_location_id IS NOT NULL AND p_loc IS NOT NULL AND p_loc<>k.binding_location_id THEN RAISE EXCEPTION 'invalid registration key' USING ERRCODE='M0036'; END IF;
 target_dept:=coalesce(k.binding_department_id,p_dept);
 target_loc:=coalesce(k.binding_location_id,p_loc);
 IF target_dept IS NOT NULL OR target_loc IS NOT NULL THEN
  SELECT id INTO book FROM mirv_dir.books WHERE org_id=target_org;
  IF target_dept IS NOT NULL AND NOT EXISTS(SELECT 1 FROM mirv_dir.records r WHERE r.id=target_dept AND r.book_id=book AND r.kind='department' AND r.archived_at IS NULL)
  THEN RAISE EXCEPTION 'invalid binding' USING ERRCODE='22023'; END IF;
  IF target_loc IS NOT NULL AND NOT EXISTS(SELECT 1 FROM mirv_dir.records r WHERE r.id=target_loc AND r.book_id=book AND r.kind='location' AND r.archived_at IS NULL)
  THEN RAISE EXCEPTION 'invalid binding' USING ERRCODE='22023'; END IF;
 END IF;
 IF EXISTS(SELECT 1 FROM mirv_agent.agent_credentials WHERE digest=p_credential_digest) THEN RAISE EXCEPTION 'invalid credential' USING ERRCODE='M0036'; END IF;
 INSERT INTO mirv_agent.agents(org_id,created_by_key_id,hostname,os,arch,agent_version,capabilities)
 VALUES(target_org,k.id,btrim(p_hostname),btrim(p_os),p_arch,p_agent_version,p_capabilities) RETURNING id INTO aid;
 INSERT INTO mirv_agent.agent_credentials(org_id,agent_id,digest,state) VALUES(target_org,aid,p_credential_digest,'active') RETURNING id INTO cid;
 UPDATE mirv_agent.registration_keys SET used_count=used_count+1,last_used_at=now_ts WHERE id=k.id;
 rid:=mirv_agent.new_request(target_org,aid,'inventory','enroll','{}'::jsonb,NULL,NULL,NULL,NULL);
 sched:=mirv_agent.effective_schedule(aid);
 PERFORM mirv_agent.record_event(target_org,aid,'agent',aid,'agent.enrolled','agent',aid,jsonb_build_object('hostname',btrim(p_hostname),'os',btrim(p_os),'arch',p_arch,'key_id',k.id,'department_id',target_dept,'location_id',target_loc));
 PERFORM mirv_agent.record_audit(target_org,'agent',aid,'agent.enrolled','agent',aid,jsonb_build_object('hostname',btrim(p_hostname),'os',btrim(p_os),'arch',p_arch,'key_id',k.id));
 RETURN jsonb_build_object('agent_id',aid,'org_id',target_org,'credential_id',cid,'config_revision',1,'server_time',now_ts,
  'schedule',sched,'limits',jsonb_build_object('poll_seconds',60,'snapshot_bytes',4194304,'result_bytes',65536),
  'capabilities',p_capabilities);
 END
$$;
-- TMS #230: set-based scheduler materializes only the next future scheduled
-- inventory request per effective rule and agent, with deterministic jitter
-- folded into scheduled_for. Stale pending scheduled requests from a changed
-- or disabled rule are canceled; running requests are never touched. Manual
-- pending requests prevent a scheduled pending request from piling up, while
-- a future occurrence already pending blocks duplicate future inserts.
CREATE OR REPLACE FUNCTION mirv_agent.scheduler_tick(p_now timestamptz DEFAULT clock_timestamp()) RETURNS integer
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE created integer:=0;
 BEGIN
 IF p_now IS NULL THEN RAISE EXCEPTION 'invalid time' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420111);
 WITH selected AS (
  SELECT a.id AS agent_id,a.org_id,s.id AS schedule_id,s.enabled,s.updated_at AS schedule_updated_at
  FROM mirv_agent.agents a
  JOIN mirv.organizations o ON o.id=a.org_id
  JOIN LATERAL (
   SELECT s0.*,CASE s0.scope_type WHEN 'agent' THEN 4 WHEN 'group' THEN 3 WHEN 'org' THEN 2 ELSE 1 END pri
   FROM mirv_agent.schedules s0
   WHERE (s0.scope_type='agent' AND s0.scope_id=a.id)
    OR (s0.scope_type='group' AND s0.scope_id=(SELECT gm.group_id FROM mirv_agent.group_members gm WHERE gm.agent_id=a.id))
    OR (s0.scope_type='org' AND s0.org_id=a.org_id)
    OR s0.scope_type='global'
   ORDER BY pri DESC LIMIT 1
  ) s ON true
  WHERE a.archived_at IS NULL AND a.revoked_at IS NULL AND o.archived_at IS NULL
 ),
 stale AS (
  SELECT c.id,c.org_id,c.agent_id
  FROM mirv_agent.requests c
  JOIN mirv_agent.agents a ON a.id=c.agent_id
  JOIN mirv.organizations o ON o.id=c.org_id
  LEFT JOIN selected r ON r.agent_id=c.agent_id
  WHERE c.state='pending' AND c.kind='inventory' AND c.reason='schedule'
   AND a.archived_at IS NULL AND a.revoked_at IS NULL AND o.archived_at IS NULL
   AND (r.schedule_id IS DISTINCT FROM c.schedule_id
        OR NOT coalesce(r.enabled,false)
        OR (r.schedule_id=c.schedule_id AND c.schedule_id IS NOT NULL
            AND c.created_at < r.schedule_updated_at))
 ),
 canceled AS (
  UPDATE mirv_agent.requests c SET state='canceled',version=c.version+1,updated_at=clock_timestamp()
  FROM stale s WHERE c.id=s.id AND c.state='pending'
  RETURNING c.id,c.org_id,c.agent_id
 )
 INSERT INTO mirv_agent.request_events(org_id,agent_id,request_id,from_state,to_state,actor_type,details)
 SELECT org_id,agent_id,id,'pending','canceled','system',jsonb_build_object('reason','schedule_changed')
 FROM canceled;
 WITH effective AS (
  SELECT a.id AS agent_id,a.org_id,a.enrolled_at,
   s.id AS schedule_id,s.scope_type,s.scope_id,s.kind,s.interval_seconds,
   coalesce(s.time_of_day,'03:00') AS time_of_day,s.cron_expr,s.timezone,
   coalesce(s.jitter_seconds,0) AS jitter_seconds,s.updated_at AS schedule_updated_at
  FROM mirv_agent.agents a
  JOIN mirv.organizations o ON o.id=a.org_id
  JOIN LATERAL (
   SELECT s0.*,CASE s0.scope_type WHEN 'agent' THEN 4 WHEN 'group' THEN 3 WHEN 'org' THEN 2 ELSE 1 END pri
   FROM mirv_agent.schedules s0
   WHERE (s0.scope_type='agent' AND s0.scope_id=a.id)
    OR (s0.scope_type='group' AND s0.scope_id=(SELECT gm.group_id FROM mirv_agent.group_members gm WHERE gm.agent_id=a.id))
    OR (s0.scope_type='org' AND s0.org_id=a.org_id)
    OR s0.scope_type='global'
   ORDER BY pri DESC LIMIT 1
  ) s ON true
  WHERE a.archived_at IS NULL AND a.revoked_at IS NULL AND o.archived_at IS NULL
   AND s.enabled
 ),
 due AS (
  SELECT e.*,lf.last_for,
   GREATEST(p_now,e.enrolled_at) AS threshold,
   GREATEST(p_now,e.enrolled_at-interval '1 microsecond') AS cron_start
  FROM effective e
  LEFT JOIN LATERAL (
   SELECT max(c.scheduled_for) AS last_for
   FROM mirv_agent.requests c
   WHERE c.agent_id=e.agent_id AND c.schedule_id=e.schedule_id
    AND c.scheduled_for IS NOT NULL
    AND c.created_at>=e.schedule_updated_at
  ) lf ON true
  WHERE NOT EXISTS (
   SELECT 1 FROM mirv_agent.requests c
   WHERE c.org_id=e.org_id AND c.agent_id=e.agent_id AND c.kind='inventory'
    AND ((c.reason='schedule' AND c.state IN ('pending','running'))
         OR (c.reason<>'schedule' AND c.state='pending')))
   AND (lf.last_for IS NULL OR lf.last_for<=p_now)
 ),
 time_cache AS MATERIALIZED (
  SELECT key.time_of_day,key.timezone,key.threshold,min(t.candidate_ts) AS candidate
  FROM (
   SELECT DISTINCT time_of_day,timezone,threshold
   FROM due WHERE kind='time'
  ) key
  CROSS JOIN generate_series(0,7) AS days(day_offset)
  CROSS JOIN LATERAL (
   SELECT ts AS candidate_ts
   FROM unnest(mirv_agent.cron_resolve_local(
    date_trunc('day',key.threshold AT TIME ZONE key.timezone)
     +make_interval(days=>days.day_offset)+key.time_of_day::time,
    key.timezone,
    mirv_agent.cron_offsets(
     date_trunc('day',key.threshold AT TIME ZONE key.timezone)
      +make_interval(days=>days.day_offset),key.timezone)
   )) AS ts
   WHERE ts>p_now AND ts>=key.threshold
  ) t
  GROUP BY key.time_of_day,key.timezone,key.threshold
 ),
 cron_cache AS MATERIALIZED (
  SELECT key.cron_expr,key.timezone,key.cron_start,
   mirv_agent.cron_next(key.cron_expr,key.cron_start,key.timezone) AS candidate
  FROM (
   SELECT DISTINCT cron_expr,timezone,cron_start
   FROM due WHERE kind='cron'
  ) key
 ),
 candidates AS (
  SELECT d.agent_id,d.org_id,d.schedule_id,d.scope_type,d.scope_id,d.jitter_seconds,
   CASE d.kind
    WHEN 'interval' THEN CASE WHEN coalesce(d.interval_seconds,0)<1 THEN NULL
     WHEN p_now<d.enrolled_at THEN d.enrolled_at+make_interval(secs=>d.interval_seconds)
     ELSE d.enrolled_at+make_interval(secs=>((floor(extract(epoch FROM (p_now-d.enrolled_at)))::bigint/d.interval_seconds+1)*d.interval_seconds)::double precision) END
    WHEN 'time' THEN tc.candidate
    WHEN 'cron' THEN cc.candidate
   END AS candidate
  FROM due d
  LEFT JOIN time_cache tc ON d.kind='time' AND tc.time_of_day=d.time_of_day
   AND tc.timezone=d.timezone AND tc.threshold=d.threshold
  LEFT JOIN cron_cache cc ON d.kind='cron' AND cc.cron_expr=d.cron_expr
   AND cc.timezone=d.timezone AND cc.cron_start=d.cron_start
 ),
 scheduled AS (
  SELECT c.agent_id,c.org_id,c.schedule_id,c.candidate,
   mirv_agent.schedule_jitter(c.agent_id,c.schedule_id,c.scope_type,c.scope_id,c.candidate,coalesce(c.jitter_seconds,0)) AS jit
  FROM candidates c
  WHERE c.candidate IS NOT NULL
 ),
 inserted AS (
  INSERT INTO mirv_agent.requests(org_id,agent_id,kind,reason,payload,schedule_id,scheduled_for)
  SELECT s.org_id,s.agent_id,'inventory','schedule','{}'::jsonb,s.schedule_id,
   s.candidate+make_interval(secs=>s.jit)
  FROM scheduled s
  ORDER BY s.agent_id,s.schedule_id
  ON CONFLICT(agent_id,schedule_id,scheduled_for) WHERE schedule_id IS NOT NULL AND scheduled_for IS NOT NULL DO NOTHING
  RETURNING id,org_id,agent_id,schedule_id,scheduled_for
 )
 INSERT INTO mirv_agent.request_events(org_id,agent_id,request_id,from_state,to_state,actor_type,details)
 SELECT org_id,agent_id,id,NULL,'pending','system',jsonb_build_object('schedule_id',schedule_id,'scheduled_for',scheduled_for)
 FROM inserted;
 GET DIAGNOSTICS created=ROW_COUNT;
 RETURN created;
 END
$$;
CREATE OR REPLACE FUNCTION mirv_agent.agent_list_json(p_agent uuid) RETURNS jsonb
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE result jsonb;
 BEGIN
 SELECT mirv_agent.core_json(a.id)||jsonb_build_object(
  'group',(SELECT jsonb_build_object('id',g.id,'name',g.name) FROM mirv_agent.group_members gm JOIN mirv_agent.groups g ON g.id=gm.group_id WHERE gm.agent_id=a.id),
  'last_inventory_at',(SELECT max(s.received_at) FROM mirv_agent.snapshots s WHERE s.org_id=a.org_id AND s.agent_id=a.id),
  'next_inventory_at',(SELECT min(r.scheduled_for) FROM mirv_agent.requests r WHERE r.org_id=a.org_id AND r.agent_id=a.id AND r.state='pending' AND r.scheduled_for IS NOT NULL),
  'active_request_count',(SELECT count(*) FROM mirv_agent.requests r WHERE r.org_id=a.org_id AND r.agent_id=a.id AND r.state IN ('pending','running')))
 INTO result
 FROM mirv_agent.agents a WHERE a.id=p_agent;
 RETURN result;
 END
$$;
CREATE OR REPLACE FUNCTION mirv_agent.agent_detail(p_token bytea,p_id uuid)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_agent.agents%ROWTYPE; role_name text; result jsonb;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR p_id IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO a FROM mirv_agent.agents WHERE id=p_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,a.org_id);
 IF role_name IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 result:=mirv_agent.agent_list_json(a.id)||jsonb_build_object('role',role_name,
  'effective_schedule',mirv_agent.effective_schedule(a.id),
  'active_requests',(SELECT coalesce(jsonb_agg(mirv_agent.request_json(r.id) ORDER BY r.created_at,r.id),'[]'::jsonb) FROM mirv_agent.requests r WHERE r.org_id=a.org_id AND r.agent_id=a.id AND r.state IN ('pending','running')),
  'latest_snapshot',(SELECT jsonb_build_object('sample_id',s.sample_id,'snapshot_id',s.id,'collected_at',s.collected_at,'received_at',s.received_at,'summary',s.summary,'content_sha256',encode(s.content_sha256,'hex')) FROM mirv_agent.snapshots s WHERE s.org_id=a.org_id AND s.agent_id=a.id ORDER BY s.collected_at DESC,s.id LIMIT 1),
  'versions',(SELECT coalesce(jsonb_agg(jsonb_build_object('version',v.agent_version,'collector_version',v.collector_version,'at',v.received_at) ORDER BY v.received_at DESC),'[]'::jsonb) FROM (SELECT DISTINCT ON (s.agent_version) s.agent_version,s.collector_version,s.received_at FROM mirv_agent.snapshots s WHERE s.agent_id=a.id ORDER BY s.agent_version,s.received_at DESC LIMIT 20) v));
 RETURN result;
 END
$$;
CREATE OR REPLACE FUNCTION mirv_agent.agent_history(p_token bytea,p_id uuid,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_agent.agents%ROWTYPE;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR p_id IS NULL OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO a FROM mirv_agent.agents WHERE id=p_id;
 IF NOT FOUND OR mirv_dir.org_role(actor,a.org_id) IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(x ORDER BY x->>'occurred_at' DESC),'[]'::jsonb) FROM (
  SELECT x FROM (
   SELECT jsonb_build_object('kind','event','id',e.id,'action',e.action,'actor_type',e.actor_type,'actor_id',e.actor_id,'object_type',e.object_type,'object_id',e.object_id,'details',e.details,'occurred_at',e.occurred_at) x
   FROM mirv_agent.agent_events e WHERE e.org_id=a.org_id AND e.agent_id=a.id
   UNION ALL
   SELECT jsonb_build_object('kind','request','id',re.id,'request_id',re.request_id,'from_state',re.from_state,'action',re.to_state,'actor_type',re.actor_type,'actor_id',re.actor_id,'details',re.details,'occurred_at',re.occurred_at) x
   FROM mirv_agent.request_events re WHERE re.org_id=a.org_id AND re.agent_id=a.id
   UNION ALL
   SELECT jsonb_build_object('kind','snapshot','id',s.id,'action','snapshot.'||s.source,'details',jsonb_build_object('sample_id',s.sample_id,'os',s.agent_version),'occurred_at',s.received_at) x
   FROM mirv_agent.snapshots s WHERE s.org_id=a.org_id AND s.agent_id=a.id
  ) u ORDER BY x->>'occurred_at' DESC LIMIT 100 OFFSET p_offset
 ) q);
 END
$$;
CREATE OR REPLACE FUNCTION mirv_agent.agent_set_archived(p_token bytea,p_id uuid,p_action text,p_key text,p_version integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_agent.agents%ROWTYPE; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; r record;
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
  FOR r IN SELECT id,state FROM mirv_agent.requests WHERE org_id=a.org_id AND agent_id=p_id AND state IN ('pending','running') FOR UPDATE LOOP
   UPDATE mirv_agent.requests SET state='canceled',version=version+1,updated_at=clock_timestamp() WHERE id=r.id;
   INSERT INTO mirv_agent.request_events(org_id,agent_id,request_id,from_state,to_state,actor_type,actor_id,details)
   VALUES(a.org_id,p_id,r.id,r.state,'canceled','user',actor,jsonb_build_object('reason','agent_archived'));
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
DROP FUNCTION IF EXISTS mirv_agent.artifact_for_update(bytea,uuid,text);
CREATE FUNCTION mirv_agent.artifact_for_update(p_digest bytea,p_request uuid,p_artifact text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE a record; q mirv_agent.requests%ROWTYPE; r mirv_agent.artifact_releases%ROWTYPE; result jsonb;
 BEGIN
 SELECT * INTO a FROM mirv_agent.agent_auth(p_digest);
 IF NOT FOUND THEN RAISE EXCEPTION 'invalid credential' USING ERRCODE='M0031'; END IF;
 IF a.org_archived THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 IF p_request IS NULL OR p_artifact IS NULL OR p_artifact !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF NOT mirv_agent.touch_limit('agent:artifact:'||encode(p_digest,'hex'),120,60) THEN RAISE EXCEPTION 'rate limited' USING ERRCODE='M0038'; END IF;
 SELECT * INTO q FROM mirv_agent.requests WHERE id=p_request AND org_id=a.org_id AND agent_id=a.agent_id AND kind='update';
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF q.state NOT IN ('pending','running') THEN RAISE EXCEPTION 'request unavailable' USING ERRCODE='M0015'; END IF;
 IF q.payload->>'artifact' IS DISTINCT FROM p_artifact THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 SELECT * INTO r FROM mirv_agent.artifact_releases WHERE version=q.payload->>'version' AND artifact=p_artifact;
 IF NOT FOUND OR r.os<>q.payload->>'os' OR r.arch<>q.payload->>'arch' OR encode(r.sha256,'hex')<>q.payload->>'sha256'
  OR r.size_bytes<>(q.payload->>'size')::bigint OR r.min_version<>q.payload->>'min_version' OR r.key_id<>q.payload->>'key_id' OR r.signature<>q.payload->>'signature'
 THEN RAISE EXCEPTION 'artifact unavailable' USING ERRCODE='M0014'; END IF;
 PERFORM mirv_agent.agent_touch(p_digest);
 result:=mirv_agent.artifact_release_json(r.version,r.artifact);
 RETURN result;
 END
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
 -- Fail closed as modules are added. Each module implements its own
 -- detach/delete handler; agent rows below are operational and removed.
 IF EXISTS(SELECT 1 FROM pg_constraint c
 WHERE c.contype='f' AND c.confrelid='mirv.organizations'::regclass
 AND NOT(c.conrelid='mirv.memberships'::regclass AND c.conname='memberships_org_id_fkey')
 AND NOT(c.conrelid='mirv_kb.collections'::regclass AND c.conname='collections_org_id_fkey')
 AND NOT(c.conrelid='mirv_auth.integration_tokens'::regclass AND c.conname='integration_tokens_org_id_fkey')
 AND NOT(c.conrelid='mirv_dir.books'::regclass AND c.conname='books_org_id_fkey')
 AND NOT(c.conrelid='mirv_vault.keys'::regclass AND c.conname='keys_org_id_fkey')
 AND NOT(c.conrelid='mirv_inv.assets'::regclass AND c.conname='assets_org_id_fkey')
 AND NOT(c.conrelid='mirv_inv.stock_items'::regclass AND c.conname='stock_items_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.registration_keys'::regclass AND c.conname='registration_keys_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.agents'::regclass AND c.conname='agents_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.agent_events'::regclass AND c.conname='agent_events_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.groups'::regclass AND c.conname='groups_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.schedules'::regclass AND c.conname='schedules_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.snapshots'::regclass AND c.conname='snapshots_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.observations'::regclass AND c.conname='observations_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.observation_assets'::regclass AND c.conname='observation_assets_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.discrepancies'::regclass AND c.conname='discrepancies_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.stock_suggestions'::regclass AND c.conname='stock_suggestions_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.agent_policies'::regclass AND c.conname='agent_policies_org_id_fkey'))
 THEN RAISE EXCEPTION 'unhandled dependencies' USING ERRCODE='M0003'; END IF;
 IF EXISTS(SELECT 1 FROM mirv_vault.keys WHERE org_id=p_id) THEN RAISE EXCEPTION 'unhandled dependencies' USING ERRCODE='M0003'; END IF;
 IF (EXISTS(SELECT 1 FROM mirv_kb.collections WHERE org_id=p_id) OR EXISTS(SELECT 1 FROM mirv_dir.records r JOIN mirv_dir.books b ON b.id=r.book_id WHERE b.org_id=p_id)
  OR EXISTS(SELECT 1 FROM mirv_inv.assets WHERE org_id=p_id) OR EXISTS(SELECT 1 FROM mirv_inv.stock_items WHERE org_id=p_id)
  OR EXISTS(SELECT 1 FROM mirv_agent.registration_keys WHERE org_id=p_id) OR EXISTS(SELECT 1 FROM mirv_agent.agents WHERE org_id=p_id)
  OR EXISTS(SELECT 1 FROM mirv_agent.groups WHERE org_id=p_id) OR EXISTS(SELECT 1 FROM mirv_agent.schedules WHERE org_id=p_id)
  OR EXISTS(SELECT 1 FROM mirv_agent.snapshots WHERE org_id=p_id) OR EXISTS(SELECT 1 FROM mirv_agent.agent_policies WHERE org_id=p_id)
 )
 AND p_snapshot IS DISTINCT FROM (mirv_kb.purge_snapshot(p_id)->>'snapshot')
 THEN RAISE EXCEPTION 'impact changed' USING ERRCODE='M0012'; END IF;
 -- Agent module handler: operational rows are removed in both modes; agent
 -- registrations cannot be detached from their fixed organization. Minimal
 -- audit and request tombstones remain. Inventory is never cascaded from here.
 UPDATE mirv_agent.agent_requests SET result='{}'::jsonb WHERE org_id=p_id;
 UPDATE mirv_agent.agent_audit_events SET details='{}'::jsonb WHERE org_id=p_id;
 DELETE FROM mirv_agent.discrepancies WHERE org_id=p_id;
 DELETE FROM mirv_agent.stock_suggestions WHERE org_id=p_id;
 DELETE FROM mirv_agent.observation_assets WHERE org_id=p_id;
 DELETE FROM mirv_agent.observation_identifiers i USING mirv_agent.observations o WHERE i.observation_id=o.id AND o.org_id=p_id;
 DELETE FROM mirv_agent.observations WHERE org_id=p_id;
 DELETE FROM mirv_agent.snapshots WHERE org_id=p_id;
 DELETE FROM mirv_agent.request_events WHERE org_id=p_id;
 DELETE FROM mirv_agent.requests WHERE org_id=p_id;
 DELETE FROM mirv_agent.group_members WHERE org_id=p_id;
 DELETE FROM mirv_agent.schedules WHERE org_id=p_id;
 DELETE FROM mirv_agent.groups WHERE org_id=p_id;
 DELETE FROM mirv_agent.agent_credentials WHERE org_id=p_id;
 DELETE FROM mirv_agent.agents WHERE org_id=p_id;
 DELETE FROM mirv_agent.agent_events WHERE org_id=p_id;
 DELETE FROM mirv_agent.registration_keys WHERE org_id=p_id;
 DELETE FROM mirv_agent.agent_policies WHERE org_id=p_id;
 IF p_mode='detach' THEN
  UPDATE mirv_inv.history h SET org_id=NULL,custodian_id=actor
  FROM mirv_inv.assets a WHERE h.asset_id=a.id AND a.org_id=p_id AND h.org_id=p_id;
  INSERT INTO mirv_inv.history(asset_id,version,org_id,custodian_id,actor_id,action,snapshot)
  SELECT a.id,a.version+1,NULL,actor,actor,'detach',mirv_inv.asset_json(a.id)
  FROM mirv_inv.assets a WHERE a.org_id=p_id;
  UPDATE mirv_inv.assets SET org_id=NULL,custodian_id=actor,dir_book_id=NULL,department_id=NULL,location_id=NULL,user_id=NULL,responsible_id=NULL,version=version+1,updated_at=clock_timestamp() WHERE org_id=p_id;
  UPDATE mirv_inv.stock_events e SET org_id=NULL,custodian_id=actor FROM mirv_inv.stock_items i WHERE e.item_id=i.id AND i.org_id=p_id AND e.org_id=p_id;
  UPDATE mirv_inv.stock_lots l SET location_label=coalesce((SELECT name FROM mirv_dir.records WHERE id=l.location_id),l.location_label),location_id=NULL FROM mirv_inv.stock_items i WHERE l.item_id=i.id AND i.org_id=p_id;
  INSERT INTO mirv_inv.stock_events(item_id,version,org_id,custodian_id,actor_id,action,data)
  SELECT id,version+1,NULL,actor,actor,'detach','{}'::jsonb FROM mirv_inv.stock_items WHERE org_id=p_id;
  UPDATE mirv_inv.stock_items SET org_id=NULL,custodian_id=actor,version=version+1,updated_at=clock_timestamp() WHERE org_id=p_id;
  UPDATE mirv_dir.books SET org_id=NULL,custodian_id=actor WHERE org_id=p_id;
  UPDATE mirv_kb.documents d SET acl_users='{}',acl_version=d.acl_version+1 FROM mirv_kb.collections c WHERE d.collection_id=c.id AND c.org_id=p_id;
  UPDATE mirv_kb.collections SET org_id=NULL,custodian_id=actor,acl_users='{}',acl_version=acl_version+1 WHERE org_id=p_id;
 ELSE
  DELETE FROM mirv_inv.history h USING mirv_inv.assets a WHERE h.asset_id=a.id AND a.org_id=p_id;
  DELETE FROM mirv_inv.assets WHERE org_id=p_id;
  DELETE FROM mirv_inv.stock_events e USING mirv_inv.stock_items i WHERE e.item_id=i.id AND i.org_id=p_id;
  DELETE FROM mirv_inv.stock_lots l USING mirv_inv.stock_items i WHERE l.item_id=i.id AND i.org_id=p_id;
  DELETE FROM mirv_inv.stock_items WHERE org_id=p_id;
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
 UPDATE mirv_auth.org_requests SET name='' WHERE org_id=p_id;
 DELETE FROM mirv_auth.integration_tokens WHERE org_id=p_id;
 DELETE FROM mirv.memberships WHERE org_id=p_id;
 DELETE FROM mirv.organizations WHERE id=p_id;
 END
$$;
CREATE OR REPLACE FUNCTION mirv_agent.integration_call(p_hash bytea,p_action text,p_args jsonb) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; tid uuid; temporary bytea; result jsonb; org uuid; obj_id uuid; agent_id uuid; target_org uuid;
  need_write boolean; offset_value integer; scope_type text; scope_id uuid; action text; fields jsonb;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT user_id INTO actor FROM mirv_auth.integration_principal(p_hash);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT t.id INTO tid FROM mirv_auth.integration_tokens t WHERE t.token_hash=p_hash;
 IF p_action IS NULL OR p_args IS NULL OR jsonb_typeof(p_args)<>'object' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_action NOT IN (
  'agent.list','agent.get','agent.history','agent.requests','agent.registration_keys','agent.schedules',
  'agent.discovered','agent.discrepancies','agent.stock_suggestions','agent.policy_get',
  'agent.schedule_write','agent.group_write','agent.request_create','agent.request_bulk','agent.request_cancel',
  'agent.discovered_match','agent.discrepancy_resolve','agent.stock_suggestion_resolve','agent.policy_put')
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 org:=nullif(p_args->>'org_id','')::uuid;
 IF org IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 need_write:=p_action IN ('agent.schedule_write','agent.group_write','agent.request_create','agent.request_bulk','agent.request_cancel',
  'agent.discovered_match','agent.discrepancy_resolve','agent.stock_suggestion_resolve','agent.policy_put');
 IF NOT mirv_auth.scope_allows(p_hash,org,need_write) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 obj_id:=nullif(p_args->>'id','')::uuid;
 agent_id:=nullif(p_args->>'agent_id','')::uuid;
 offset_value:=coalesce((p_args->>'offset')::integer,0);
 IF offset_value NOT BETWEEN 0 AND 100000 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_action IN ('agent.get','agent.history') THEN
  IF obj_id IS NULL OR NOT EXISTS(SELECT 1 FROM mirv_agent.agents a WHERE a.id=obj_id AND a.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='agent.requests' AND agent_id IS NOT NULL THEN
  IF NOT EXISTS(SELECT 1 FROM mirv_agent.agents a WHERE a.id=agent_id AND a.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='agent.schedule_write' THEN
  IF obj_id IS NOT NULL THEN
   IF NOT EXISTS(SELECT 1 FROM mirv_agent.schedules s WHERE s.id=obj_id AND s.org_id=org AND s.scope_type<>'global') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
  ELSE
   scope_type:=coalesce(p_args->>'scope_type','org');
   IF scope_type NOT IN ('org','group','agent') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  END IF;
 ELSIF p_action='agent.group_write' THEN
  action:=coalesce(p_args->>'action','create');
  IF action NOT IN ('create','update','delete') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  IF action<>'create' AND (obj_id IS NULL OR NOT EXISTS(SELECT 1 FROM mirv_agent.groups g WHERE g.id=obj_id AND g.org_id=org)) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='agent.request_create' THEN
  IF agent_id IS NULL OR NOT EXISTS(SELECT 1 FROM mirv_agent.agents a WHERE a.id=agent_id AND a.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='agent.request_cancel' THEN
  IF obj_id IS NULL OR NOT EXISTS(SELECT 1 FROM mirv_agent.requests r WHERE r.id=obj_id AND r.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='agent.discovered_match' THEN
  IF obj_id IS NULL OR NOT EXISTS(SELECT 1 FROM mirv_agent.observations o WHERE o.id=obj_id AND o.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='agent.discrepancy_resolve' THEN
  IF obj_id IS NULL OR NOT EXISTS(SELECT 1 FROM mirv_agent.discrepancies d WHERE d.id=obj_id AND d.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='agent.stock_suggestion_resolve' THEN
  IF obj_id IS NULL OR NOT EXISTS(SELECT 1 FROM mirv_agent.stock_suggestions g WHERE g.id=obj_id AND g.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 END IF;
 temporary:=sha256(convert_to(gen_random_uuid()::text||gen_random_uuid()::text,'UTF8'));
 INSERT INTO mirv_auth.sessions(token_hash,user_id,expires_at) VALUES(temporary,actor,clock_timestamp()+interval '1 minute');
 IF p_action='agent.list' THEN
  result:=mirv_agent.agents_list(temporary,org,coalesce(p_args->>'status',''),coalesce(p_args->>'os',''),nullif(p_args->>'group_id','')::uuid,coalesce(p_args->>'q',''),offset_value);
 ELSIF p_action='agent.get' THEN result:=mirv_agent.agent_detail(temporary,obj_id);
 ELSIF p_action='agent.history' THEN result:=mirv_agent.agent_history(temporary,obj_id,offset_value);
 ELSIF p_action='agent.requests' THEN
  result:=mirv_agent.requests_list(temporary,org,agent_id,coalesce(p_args->>'state',''),coalesce(p_args->>'kind',''),offset_value);
 ELSIF p_action='agent.registration_keys' THEN
  result:=mirv_agent.registration_keys_list(temporary,org,coalesce(p_args->>'scope',''),coalesce(p_args->>'state',''),offset_value);
 ELSIF p_action='agent.schedules' THEN
  result:=mirv_agent.schedules_list(temporary,org,coalesce(p_args->>'scope_type',''),nullif(p_args->>'scope_id','')::uuid,offset_value);
 ELSIF p_action='agent.discovered' THEN
  result:=mirv_agent.discovered_list(temporary,org,coalesce(p_args->>'match_state',''),coalesce(p_args->>'q',''),offset_value);
 ELSIF p_action='agent.discrepancies' THEN
  result:=mirv_agent.discrepancies_list(temporary,org,coalesce(p_args->>'status',''),offset_value);
 ELSIF p_action='agent.stock_suggestions' THEN
  result:=mirv_agent.stock_suggestions_list(temporary,org,coalesce(p_args->>'status',''),offset_value);
 ELSIF p_action='agent.policy_get' THEN result:=mirv_agent.agent_policy_get(temporary,org);
 ELSIF p_action='agent.schedule_write' THEN
  IF obj_id IS NOT NULL THEN
   result:=mirv_agent.schedule_write(temporary,obj_id,coalesce(p_args->>'action','update'),coalesce(p_args->'fields','{}'::jsonb),coalesce((p_args->>'version')::integer,0),p_args->>'request_key');
  ELSE
   scope_type:=coalesce(p_args->>'scope_type','org');
   scope_id:=CASE WHEN scope_type='org' THEN org ELSE nullif(p_args->>'scope_id','')::uuid END;
   result:=mirv_agent.schedule_create(temporary,scope_type,scope_id,org,coalesce(p_args->>'kind','time'),
    CASE WHEN p_args ? 'interval_seconds' THEN (p_args->>'interval_seconds')::integer ELSE NULL END,
    nullif(p_args->>'time_of_day',''),nullif(p_args->>'cron_expr',''),coalesce(p_args->>'timezone','UTC'),
    coalesce((p_args->>'jitter_seconds')::integer,0),coalesce((p_args->>'enabled')::boolean,true),p_args->>'request_key');
  END IF;
 ELSIF p_action='agent.group_write' THEN
  IF action='create' THEN
   result:=mirv_agent.group_create(temporary,org,p_args->>'name',coalesce(p_args->>'description',''),p_args->>'request_key');
  ELSE
   result:=mirv_agent.group_write(temporary,obj_id,action,coalesce(p_args->>'name',''),coalesce(p_args->>'description',''),coalesce((p_args->>'version')::integer,0),p_args->>'request_key');
  END IF;
 ELSIF p_action='agent.request_create' THEN
  result:=mirv_agent.request_create(temporary,agent_id,coalesce(p_args->>'kind','inventory'),coalesce(p_args->>'reason','manual'),coalesce(p_args->'payload','{}'::jsonb),p_args->>'request_key');
 ELSIF p_action='agent.request_bulk' THEN
  result:=mirv_agent.requests_bulk(temporary,org,(SELECT array_agg(x::uuid) FROM jsonb_array_elements_text(coalesce(p_args->'agent_ids','[]'::jsonb)) x),
   coalesce(p_args->>'kind','inventory'),'bulk',coalesce(p_args->'payload','{}'::jsonb),coalesce((p_args->>'jitter_seconds')::integer,0),p_args->>'request_key');
 ELSIF p_action='agent.request_cancel' THEN
  result:=mirv_agent.request_cancel(temporary,obj_id,p_args->>'request_key');
 ELSIF p_action='agent.discovered_match' THEN
  result:=mirv_agent.discovered_match(temporary,obj_id,p_args->>'action',nullif(p_args->>'asset_id','')::uuid,p_args->>'request_key',coalesce((p_args->>'version')::integer,0));
 ELSIF p_action='agent.discrepancy_resolve' THEN
  result:=mirv_agent.discrepancy_resolve(temporary,obj_id,p_args->>'action',p_args->>'request_key',coalesce((p_args->>'version')::integer,0));
 ELSIF p_action='agent.stock_suggestion_resolve' THEN
  result:=mirv_agent.stock_suggestion_resolve(temporary,obj_id,p_args->>'action',p_args->>'request_key',coalesce((p_args->>'version')::integer,0));
 ELSE
  result:=mirv_agent.agent_policy_put(temporary,org,(p_args->>'auto_create_unrecorded')::boolean,coalesce((p_args->>'retention_days')::integer,365),coalesce((p_args->>'version')::integer,0),p_args->>'request_key');
 END IF;
 DELETE FROM mirv_auth.sessions WHERE token_hash=temporary;
 UPDATE mirv_auth.integration_tokens SET last_used_at=clock_timestamp() WHERE token_hash=p_hash;
 INSERT INTO mirv_auth.integration_audit(token_id,user_id,org_id,action) VALUES(tid,actor,org,'mcp.'||p_action);
 RETURN result;
 END
$$;
DROP TABLE mirv_agent.command_events;
DROP TABLE mirv_agent.commands;
REVOKE ALL ON FUNCTION mirv_agent.request_json(uuid),mirv_agent.request_payload_valid(text,jsonb),mirv_agent.request_result_valid(text,jsonb),
 mirv_agent.new_request(uuid,uuid,text,text,jsonb,uuid,uuid,uuid,timestamptz),mirv_agent.request_result(bytea,uuid,text,jsonb,text,text),
 mirv_agent.requests_list(bytea,uuid,uuid,text,text,integer),mirv_agent.request_detail(bytea,uuid),
 mirv_agent.request_create(bytea,uuid,text,text,jsonb,text),mirv_agent.request_cancel(bytea,uuid,text),
 mirv_agent.requests_bulk(bytea,uuid,uuid[],text,text,jsonb,integer,text),mirv_agent.requests_cancel_bulk(bytea,uuid[],text),
 mirv_agent.agent_config(bytea,integer),mirv_agent.enroll(bytea,uuid,uuid,uuid,text,text,text,text,jsonb,text,bytea),
 mirv_agent.scheduler_tick(timestamptz),mirv_agent.artifact_for_update(bytea,uuid,text),
 mirv_agent.integration_call(bytea,text,jsonb),mirv_auth.purge_organization(bytea,uuid,text,text,text),
 mirv_agent.agent_list_json(uuid),mirv_agent.agent_detail(bytea,uuid),mirv_agent.agent_history(bytea,uuid,integer),
 mirv_agent.agent_set_archived(bytea,uuid,text,text,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION mirv_agent.new_request(uuid,uuid,text,text,jsonb,uuid,uuid,uuid,timestamptz) FROM mirv_runtime;
GRANT EXECUTE ON FUNCTION
 mirv_agent.request_result(bytea,uuid,text,jsonb,text,text),
 mirv_agent.requests_list(bytea,uuid,uuid,text,text,integer),mirv_agent.request_detail(bytea,uuid),
 mirv_agent.request_create(bytea,uuid,text,text,jsonb,text),mirv_agent.request_cancel(bytea,uuid,text),
 mirv_agent.requests_bulk(bytea,uuid,uuid[],text,text,jsonb,integer,text),mirv_agent.requests_cancel_bulk(bytea,uuid[],text),
 mirv_agent.agent_config(bytea,integer),mirv_agent.enroll(bytea,uuid,uuid,uuid,text,text,text,text,jsonb,text,bytea),
 mirv_agent.scheduler_tick(timestamptz),mirv_agent.artifact_for_update(bytea,uuid,text),
 mirv_agent.integration_call(bytea,text,jsonb),mirv_auth.purge_organization(bytea,uuid,text,text,text),
 mirv_agent.agent_detail(bytea,uuid),mirv_agent.agent_history(bytea,uuid,integer),
 mirv_agent.agent_set_archived(bytea,uuid,text,text,integer) TO mirv_runtime;
