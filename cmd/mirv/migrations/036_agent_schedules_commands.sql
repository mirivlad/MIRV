-- Agent groups, scheduling rules, command queue/events and enrollment.
CREATE TABLE mirv_agent.groups (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid NOT NULL REFERENCES mirv.organizations(id),
 name text NOT NULL CHECK(length(btrim(name)) BETWEEN 1 AND 100),
 description text NOT NULL DEFAULT '' CHECK(length(description)<=4000),
 version integer NOT NULL DEFAULT 1 CHECK(version>0),
 archived_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(org_id,name),
 UNIQUE(org_id,id)
);
CREATE TABLE mirv_agent.group_members (
 agent_id uuid PRIMARY KEY,
 org_id uuid NOT NULL,
 group_id uuid NOT NULL,
 added_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(group_id,agent_id),
 FOREIGN KEY(org_id,group_id) REFERENCES mirv_agent.groups(org_id,id),
 FOREIGN KEY(org_id,agent_id) REFERENCES mirv_agent.agents(org_id,id)
);
CREATE TABLE mirv_agent.schedules (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 scope_type text NOT NULL CHECK(scope_type IN ('global','org','group','agent')),
 scope_id uuid,
 org_id uuid REFERENCES mirv.organizations(id),
 kind text NOT NULL CHECK(kind IN ('interval','time','cron')),
 interval_seconds integer,
 time_of_day text,
 cron_expr text,
 timezone text NOT NULL CHECK(length(timezone) BETWEEN 1 AND 64),
 jitter_seconds integer NOT NULL DEFAULT 0 CHECK(jitter_seconds BETWEEN 0 AND 3600),
 enabled boolean NOT NULL DEFAULT true,
 version integer NOT NULL DEFAULT 1 CHECK(version>0),
 created_by uuid REFERENCES mirv.users(id),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK((scope_type='global' AND scope_id IS NULL AND org_id IS NULL) OR (scope_type='org' AND org_id IS NOT NULL AND scope_id=org_id) OR (scope_type IN ('group','agent') AND org_id IS NOT NULL AND scope_id IS NOT NULL)),
 CHECK((kind='interval' AND interval_seconds BETWEEN 1 AND 31536000 AND time_of_day IS NULL AND cron_expr IS NULL)
  OR (kind='time' AND time_of_day ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$' AND interval_seconds IS NULL AND cron_expr IS NULL)
  OR (kind='cron' AND cron_expr IS NOT NULL AND length(cron_expr) BETWEEN 9 AND 100 AND interval_seconds IS NULL AND time_of_day IS NULL)),
 UNIQUE NULLS NOT DISTINCT(scope_type,scope_id)
);
CREATE TABLE mirv_agent.commands (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid NOT NULL,
 agent_id uuid NOT NULL,
 kind text NOT NULL CHECK(kind IN ('inventory','config','diagnostics','update')),
 reason text NOT NULL DEFAULT 'manual' CHECK(reason IN ('enroll','schedule','manual','bulk')),
 payload jsonb NOT NULL DEFAULT '{}'::jsonb CHECK(jsonb_typeof(payload)='object' AND octet_length(payload::text)<=65536),
 state text NOT NULL DEFAULT 'queued' CHECK(state IN ('queued','delivered','accepted','running','succeeded','failed','canceled','expired','superseded')),
 lease_token_digest bytea CHECK(lease_token_digest IS NULL OR octet_length(lease_token_digest)=32),
 lease_expires_at timestamptz,
 expires_at timestamptz,
 cancel_requested boolean NOT NULL DEFAULT false,
 deliver_after timestamptz NOT NULL DEFAULT clock_timestamp(),
 requested_by uuid REFERENCES mirv.users(id),
 batch_id uuid,
 schedule_id uuid REFERENCES mirv_agent.schedules(id) ON DELETE SET NULL,
 scheduled_for timestamptz,
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 10),
 result jsonb CHECK(result IS NULL OR octet_length(result::text)<=65536),
 error_code text CHECK(error_code IS NULL OR length(error_code)<=64),
 error_message text CHECK(error_message IS NULL OR length(error_message)<=512),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 version integer NOT NULL DEFAULT 1 CHECK(version>0),
 UNIQUE(org_id,id),
 FOREIGN KEY(org_id,agent_id) REFERENCES mirv_agent.agents(org_id,id)
);
CREATE INDEX agent_commands_agent ON mirv_agent.commands(org_id,agent_id,state,created_at,id);
CREATE INDEX agent_commands_org ON mirv_agent.commands(org_id,state,created_at DESC,id);
CREATE UNIQUE INDEX agent_commands_schedule_unique ON mirv_agent.commands(agent_id,schedule_id,scheduled_for) WHERE schedule_id IS NOT NULL AND scheduled_for IS NOT NULL;
CREATE TABLE mirv_agent.command_events (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid NOT NULL,
 agent_id uuid NOT NULL,
 command_id uuid NOT NULL,
 from_state text,
 to_state text NOT NULL,
 actor_type text NOT NULL CHECK(actor_type IN ('user','agent','system','mcp')),
 actor_id uuid,
 details jsonb NOT NULL DEFAULT '{}'::jsonb CHECK(jsonb_typeof(details)='object'),
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(org_id,command_id) REFERENCES mirv_agent.commands(org_id,id)
);
CREATE INDEX agent_command_events_command ON mirv_agent.command_events(command_id,occurred_at,id);
ALTER TABLE mirv_agent.groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.groups FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_groups_deny ON mirv_agent.groups USING(false) WITH CHECK(false);
ALTER TABLE mirv_agent.group_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.group_members FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_group_members_deny ON mirv_agent.group_members USING(false) WITH CHECK(false);
ALTER TABLE mirv_agent.schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.schedules FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_schedules_deny ON mirv_agent.schedules USING(false) WITH CHECK(false);
ALTER TABLE mirv_agent.commands ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.commands FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_commands_deny ON mirv_agent.commands USING(false) WITH CHECK(false);
ALTER TABLE mirv_agent.command_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.command_events FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_command_events_deny ON mirv_agent.command_events USING(false) WITH CHECK(false);
REVOKE ALL ON ALL TABLES IN SCHEMA mirv_agent FROM PUBLIC,mirv_runtime;

CREATE FUNCTION mirv_agent.schedule_validate() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE parts text[];
 BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_timezone_names WHERE name=NEW.timezone) THEN RAISE EXCEPTION 'invalid timezone' USING ERRCODE='22023'; END IF;
 IF NEW.kind='cron' THEN
  parts:=regexp_split_to_array(btrim(NEW.cron_expr),'\s+');
  IF cardinality(parts)<>5 THEN RAISE EXCEPTION 'invalid cron' USING ERRCODE='22023'; END IF;
  IF EXISTS(SELECT 1 FROM unnest(parts) p WHERE p !~ '^[0-9*/,\-]+$') THEN RAISE EXCEPTION 'invalid cron' USING ERRCODE='22023'; END IF;
 END IF;
 IF NEW.scope_type='group' AND NOT EXISTS(SELECT 1 FROM mirv_agent.groups g WHERE g.id=NEW.scope_id AND g.org_id=NEW.org_id AND g.archived_at IS NULL) THEN
  RAISE EXCEPTION 'invalid schedule scope' USING ERRCODE='22023';
 END IF;
 IF NEW.scope_type='agent' AND NOT EXISTS(SELECT 1 FROM mirv_agent.agents a WHERE a.id=NEW.scope_id AND a.org_id=NEW.org_id AND a.archived_at IS NULL) THEN
  RAISE EXCEPTION 'invalid schedule scope' USING ERRCODE='22023';
 END IF;
 RETURN NEW;
 END
$$;
CREATE TRIGGER agent_schedules_validate BEFORE INSERT OR UPDATE ON mirv_agent.schedules
 FOR EACH ROW EXECUTE FUNCTION mirv_agent.schedule_validate();
INSERT INTO mirv_agent.schedules(scope_type,scope_id,org_id,kind,time_of_day,timezone,jitter_seconds,enabled)
VALUES('global',NULL,NULL,'time','03:00','UTC',300,true);

CREATE FUNCTION mirv_agent.effective_schedule(p_agent uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 WITH a AS (SELECT id,org_id FROM mirv_agent.agents WHERE id=p_agent),
 c AS (
  SELECT s.*,CASE s.scope_type WHEN 'agent' THEN 4 WHEN 'group' THEN 3 WHEN 'org' THEN 2 ELSE 1 END pri
  FROM mirv_agent.schedules s
  WHERE (s.scope_type='agent' AND s.scope_id=p_agent)
   OR (s.scope_type='group' AND s.scope_id=(SELECT gm.group_id FROM mirv_agent.group_members gm WHERE gm.agent_id=p_agent))
   OR (s.scope_type='org' AND s.org_id=(SELECT org_id FROM a))
   OR s.scope_type='global'
 )
 SELECT jsonb_build_object('id',id,'scope_type',scope_type,'scope_id',scope_id,'kind',kind,
  'interval_seconds',interval_seconds,'time_of_day',time_of_day,'cron',cron_expr,'timezone',timezone,
  'jitter_seconds',jitter_seconds,'enabled',enabled)
 FROM c ORDER BY pri DESC LIMIT 1
$$;
CREATE FUNCTION mirv_agent.new_command(p_org uuid,p_agent uuid,p_kind text,p_reason text,p_payload jsonb,p_requested_by uuid,p_batch uuid,p_schedule uuid,p_scheduled timestamptz,p_expires timestamptz,p_deliver timestamptz)
 RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE cid uuid;
 BEGIN
 INSERT INTO mirv_agent.commands(org_id,agent_id,kind,reason,payload,requested_by,batch_id,schedule_id,scheduled_for,expires_at,deliver_after)
 VALUES(p_org,p_agent,p_kind,p_reason,coalesce(p_payload,'{}'::jsonb),p_requested_by,p_batch,p_schedule,p_scheduled,p_expires,coalesce(p_deliver,clock_timestamp()))
 RETURNING id INTO cid;
 INSERT INTO mirv_agent.command_events(org_id,agent_id,command_id,from_state,to_state,actor_type,actor_id)
 VALUES(p_org,p_agent,cid,NULL,'queued',CASE WHEN p_requested_by IS NOT NULL THEN 'user' ELSE 'system' END,p_requested_by);
 RETURN cid;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.schedule_validate(),mirv_agent.effective_schedule(uuid),mirv_agent.new_command(uuid,uuid,text,text,jsonb,uuid,uuid,uuid,timestamptz,timestamptz,timestamptz) FROM PUBLIC;
CREATE FUNCTION mirv_agent.cron_field(p_field text,p_value integer,p_min integer,p_max integer) RETURNS boolean
 LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog AS $$
 DECLARE part text; step integer; lo integer; hi integer; bits text[]; matched boolean:=false;
 BEGIN
 IF p_field IS NULL OR p_field='' THEN RETURN false; END IF;
 FOREACH part IN ARRAY regexp_split_to_array(p_field,',') LOOP
  IF part='*' THEN matched:=true;
  ELSIF part ~ '^\*/[0-9]{1,3}$' THEN
   step:=substr(part,3)::integer;
   IF step>0 AND (p_value-p_min)%step=0 THEN matched:=true; END IF;
  ELSIF part ~ '^[0-9]{1,3}-[0-9]{1,3}/[0-9]{1,3}$' THEN
   bits:=regexp_split_to_array(part,'[-/]');
   lo:=bits[1]::integer;hi:=bits[2]::integer;step:=bits[3]::integer;
   IF step>0 AND p_value BETWEEN lo AND hi AND (p_value-lo)%step=0 THEN matched:=true; END IF;
  ELSIF part ~ '^[0-9]{1,3}-[0-9]{1,3}$' THEN
   bits:=regexp_split_to_array(part,'-');
   lo:=bits[1]::integer;hi:=bits[2]::integer;
   IF p_value BETWEEN lo AND hi THEN matched:=true; END IF;
  ELSIF part ~ '^[0-9]{1,3}$' THEN
   IF p_value=part::integer OR (p_max=7 AND part::integer=7 AND p_value=0) THEN matched:=true; END IF;
  END IF;
 END LOOP;
 RETURN matched;
 END
$$;
CREATE FUNCTION mirv_agent.cron_match(p_expr text,p_ts timestamptz,p_tz text) RETURNS boolean
 LANGUAGE plpgsql STABLE SET search_path=pg_catalog AS $$
 DECLARE parts text[]; local_ts timestamp; dow integer;
 BEGIN
 parts:=regexp_split_to_array(btrim(regexp_replace(coalesce(p_expr,''),'\s+',' ','g')),' ');
 IF cardinality(parts)<>5 THEN RETURN false; END IF;
 local_ts:=p_ts AT TIME ZONE p_tz;
 dow:=extract(dow FROM local_ts)::integer;
 RETURN mirv_agent.cron_field(parts[1],extract(minute FROM local_ts)::integer,0,59)
  AND mirv_agent.cron_field(parts[2],extract(hour FROM local_ts)::integer,0,23)
  AND mirv_agent.cron_field(parts[3],extract(day FROM local_ts)::integer,1,31)
  AND mirv_agent.cron_field(parts[4],extract(month FROM local_ts)::integer,1,12)
  AND mirv_agent.cron_field(parts[5],dow,0,7);
 END
$$;
CREATE FUNCTION mirv_agent.scheduler_tick(p_now timestamptz DEFAULT clock_timestamp()) RETURNS integer
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE ag record; sch jsonb; sid uuid; interval_sec integer; jitter integer; last_for timestamptz; candidate timestamptz; local_day timestamp;
  idx integer; hash_int bigint; jit integer; created integer:=0; cmd_id uuid; local_now timestamp;
 BEGIN
 IF p_now IS NULL THEN RAISE EXCEPTION 'invalid time' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420112);
 -- Expire commands whose server deadline passed; canceled commands never start.
 UPDATE mirv_agent.commands SET state='expired',version=version+1,updated_at=clock_timestamp()
 WHERE state IN ('queued','delivered','accepted','running') AND expires_at IS NOT NULL AND expires_at<=p_now;
 FOR ag IN SELECT a.id,a.org_id,a.enrolled_at FROM mirv_agent.agents a JOIN mirv.organizations o ON o.id=a.org_id
   WHERE a.archived_at IS NULL AND a.revoked_at IS NULL AND o.archived_at IS NULL ORDER BY a.id
 LOOP
  sch:=mirv_agent.effective_schedule(ag.id);
  CONTINUE WHEN sch IS NULL OR coalesce((sch->>'enabled')::boolean,false)=false;
  sid:=nullif(sch->>'id','')::uuid;
  jitter:=coalesce((sch->>'jitter_seconds')::integer,0);
  IF sch->>'kind'='interval' THEN
   interval_sec:=coalesce((sch->>'interval_seconds')::integer,0);
   CONTINUE WHEN interval_sec<1;
   SELECT max(c.scheduled_for) INTO last_for FROM mirv_agent.commands c WHERE c.agent_id=ag.id AND c.schedule_id=sid;
   candidate:=coalesce(last_for,ag.enrolled_at)+make_interval(secs=>interval_sec);
   FOR idx IN 1..5 LOOP
    EXIT WHEN candidate>p_now;
    hash_int:=abs(('x'||substr(md5(ag.id::text||sid::text||candidate::text),1,8))::bit(32)::int)::bigint;
    jit:=CASE WHEN jitter>0 THEN hash_int%(jitter+1) ELSE 0 END;
    INSERT INTO mirv_agent.commands(org_id,agent_id,kind,reason,payload,schedule_id,scheduled_for,expires_at,deliver_after)
    VALUES(ag.org_id,ag.id,'inventory','schedule','{}'::jsonb,sid,candidate,p_now+interval '2 hours',candidate+make_interval(secs=>jit))
    ON CONFLICT(agent_id,schedule_id,scheduled_for) WHERE schedule_id IS NOT NULL AND scheduled_for IS NOT NULL DO NOTHING RETURNING id INTO cmd_id;
    IF cmd_id IS NOT NULL THEN
     INSERT INTO mirv_agent.command_events(org_id,agent_id,command_id,from_state,to_state,actor_type,details)
     VALUES(ag.org_id,ag.id,cmd_id,NULL,'queued','system',jsonb_build_object('schedule_id',sid,'scheduled_for',candidate));
     created:=created+1;
    END IF;
    candidate:=candidate+make_interval(secs=>interval_sec);
   END LOOP;
  ELSIF sch->>'kind'='time' THEN
   SELECT max(c.scheduled_for) INTO last_for FROM mirv_agent.commands c WHERE c.agent_id=ag.id AND c.schedule_id=sid;
   local_now:=p_now AT TIME ZONE (sch->>'timezone');
   local_day:=date_trunc('day',local_now)+coalesce((sch->>'time_of_day')::time,time '03:00');
   candidate:=(local_day AT TIME ZONE (sch->>'timezone'));
   IF candidate>p_now THEN candidate:=candidate-interval '1 day'; END IF;
   CONTINUE WHEN candidate < p_now - interval '26 hours' OR candidate < ag.enrolled_at
    OR (last_for IS NOT NULL AND candidate <= last_for);
   hash_int:=abs(('x'||substr(md5(ag.id::text||sid::text||candidate::text),1,8))::bit(32)::int)::bigint;
   jit:=CASE WHEN jitter>0 THEN hash_int%(jitter+1) ELSE 0 END;
   INSERT INTO mirv_agent.commands(org_id,agent_id,kind,reason,payload,schedule_id,scheduled_for,expires_at,deliver_after)
   VALUES(ag.org_id,ag.id,'inventory','schedule','{}'::jsonb,sid,candidate,p_now+interval '2 hours',candidate+make_interval(secs=>jit))
   ON CONFLICT(agent_id,schedule_id,scheduled_for) WHERE schedule_id IS NOT NULL AND scheduled_for IS NOT NULL DO NOTHING RETURNING id INTO cmd_id;
   IF cmd_id IS NOT NULL THEN
    INSERT INTO mirv_agent.command_events(org_id,agent_id,command_id,from_state,to_state,actor_type,details)
    VALUES(ag.org_id,ag.id,cmd_id,NULL,'queued','system',jsonb_build_object('schedule_id',sid,'scheduled_for',candidate));
    created:=created+1;
   END IF;
  ELSIF sch->>'kind'='cron' THEN
   candidate:=date_trunc('minute',p_now);
   CONTINUE WHEN NOT mirv_agent.cron_match(sch->>'cron',candidate,sch->>'timezone');
   hash_int:=abs(('x'||substr(md5(ag.id::text||sid::text||candidate::text),1,8))::bit(32)::int)::bigint;
   jit:=CASE WHEN jitter>0 THEN hash_int%(jitter+1) ELSE 0 END;
   INSERT INTO mirv_agent.commands(org_id,agent_id,kind,reason,payload,schedule_id,scheduled_for,expires_at,deliver_after)
   VALUES(ag.org_id,ag.id,'inventory','schedule','{}'::jsonb,sid,candidate,p_now+interval '2 hours',candidate+make_interval(secs=>jit))
   ON CONFLICT(agent_id,schedule_id,scheduled_for) WHERE schedule_id IS NOT NULL AND scheduled_for IS NOT NULL DO NOTHING RETURNING id INTO cmd_id;
   IF cmd_id IS NOT NULL THEN
    INSERT INTO mirv_agent.command_events(org_id,agent_id,command_id,from_state,to_state,actor_type,details)
    VALUES(ag.org_id,ag.id,cmd_id,NULL,'queued','system',jsonb_build_object('schedule_id',sid,'scheduled_for',candidate));
    created:=created+1;
   END IF;
  END IF;
 END LOOP;
 RETURN created;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.cron_field(text,integer,integer,integer),mirv_agent.cron_match(text,timestamptz,text),mirv_agent.scheduler_tick(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.scheduler_tick(timestamptz) TO mirv_runtime;
CREATE FUNCTION mirv_agent.enroll_limit(p_ip text,p_key_digest bytea) RETURNS boolean
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE ok boolean:=true;
 BEGIN
 IF p_ip IS NULL OR length(p_ip) NOT BETWEEN 1 AND 128 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF NOT mirv_agent.touch_limit('enroll:ip:'||p_ip,30,900) THEN ok:=false; END IF;
 IF p_key_digest IS NOT NULL AND octet_length(p_key_digest)=32 THEN
  IF NOT mirv_agent.touch_limit('enroll:key:'||encode(p_key_digest,'hex'),60,900) THEN ok:=false; END IF;
 ELSIF p_key_digest IS NOT NULL THEN
  RAISE EXCEPTION 'invalid input' USING ERRCODE='22023';
 END IF;
 RETURN ok;
 END
$$;
CREATE FUNCTION mirv_agent.enroll(p_key_digest bytea,p_org uuid,p_dept uuid,p_loc uuid,p_hostname text,p_os text,p_arch text,p_agent_version text,p_capabilities jsonb,p_nonce text,p_credential_digest bytea)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE k mirv_agent.registration_keys%ROWTYPE; target_org uuid; target_dept uuid; target_loc uuid; book uuid; aid uuid; cid uuid; cmd uuid; now_ts timestamptz:=clock_timestamp(); archived timestamptz; sched jsonb;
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
 INSERT INTO mirv_agent.agents(org_id,created_by_key_id,hostname,os,arch,agent_version,capabilities,last_seen_at)
 VALUES(target_org,k.id,btrim(p_hostname),btrim(p_os),p_arch,p_agent_version,p_capabilities,now_ts) RETURNING id INTO aid;
 INSERT INTO mirv_agent.agent_credentials(org_id,agent_id,digest,state) VALUES(target_org,aid,p_credential_digest,'active') RETURNING id INTO cid;
 UPDATE mirv_agent.registration_keys SET used_count=used_count+1,last_used_at=now_ts WHERE id=k.id;
 cmd:=mirv_agent.new_command(target_org,aid,'inventory','enroll','{}'::jsonb,NULL,NULL,NULL,NULL,now_ts+interval '2 hours',now_ts);
 sched:=mirv_agent.effective_schedule(aid);
 PERFORM mirv_agent.record_event(target_org,aid,'agent',aid,'agent.enrolled','agent',aid,jsonb_build_object('hostname',btrim(p_hostname),'os',btrim(p_os),'arch',p_arch,'key_id',k.id,'department_id',target_dept,'location_id',target_loc));
 PERFORM mirv_agent.record_audit(target_org,'agent',aid,'agent.enrolled','agent',aid,jsonb_build_object('hostname',btrim(p_hostname),'os',btrim(p_os),'arch',p_arch,'key_id',k.id));
 RETURN jsonb_build_object('agent_id',aid,'org_id',target_org,'credential_id',cid,'config_revision',1,'server_time',now_ts,
  'schedule',sched,'limits',jsonb_build_object('poll_seconds',60,'snapshot_bytes',4194304,'command_result_bytes',65536),
  'capabilities',p_capabilities,'enrollment_command_id',cmd);
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.enroll_limit(text,bytea),mirv_agent.enroll(bytea,uuid,uuid,uuid,text,text,text,text,jsonb,text,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.enroll_limit(text,bytea),mirv_agent.enroll(bytea,uuid,uuid,uuid,text,text,text,text,jsonb,text,bytea) TO mirv_runtime;
CREATE FUNCTION mirv_agent.agent_config(p_digest bytea,p_since integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE ar record; now_ts timestamptz:=clock_timestamp(); c record; cmds jsonb:='[]'::jsonb; tok text; tokdig bytea; sid uuid; sched jsonb;
  new_state text; cmd_obj jsonb; limit_ok boolean;
 BEGIN
 SELECT * INTO ar FROM mirv_agent.agent_auth(p_digest);
 IF NOT FOUND THEN RAISE EXCEPTION 'invalid credential' USING ERRCODE='M0031'; END IF;
 IF ar.org_archived THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 IF p_since IS NULL OR p_since NOT BETWEEN 0 AND 2147483647 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF NOT mirv_agent.touch_limit('agent:poll:'||encode(p_digest,'hex'),600,60) THEN RAISE EXCEPTION 'rate limited' USING ERRCODE='M0038'; END IF;
 PERFORM mirv_agent.agent_touch(p_digest);
 -- Cancel requests take effect before materializing the poll response.
 FOR c IN SELECT id,state FROM mirv_agent.commands WHERE org_id=ar.org_id AND agent_id=ar.agent_id
  AND state IN ('queued','delivered','accepted','running') AND cancel_requested ORDER BY id FOR UPDATE
 LOOP
  INSERT INTO mirv_agent.command_events(org_id,agent_id,command_id,from_state,to_state,actor_type,details)
  VALUES(ar.org_id,ar.agent_id,c.id,c.state,'canceled','system',jsonb_build_object('reason','cancel_requested'));
  UPDATE mirv_agent.commands SET state='canceled',version=version+1,updated_at=now_ts WHERE id=c.id;
 END LOOP;
 UPDATE mirv_agent.commands SET state='expired',version=version+1,updated_at=now_ts
  WHERE org_id=ar.org_id AND agent_id=ar.agent_id AND state IN ('queued','delivered','accepted','running') AND expires_at IS NOT NULL AND expires_at<=now_ts;
 FOR c IN SELECT * FROM mirv_agent.commands WHERE org_id=ar.org_id AND agent_id=ar.agent_id
  AND state IN ('queued','delivered') AND deliver_after<=now_ts AND (expires_at IS NULL OR expires_at>now_ts)
  AND (state='queued' OR lease_expires_at IS NULL OR lease_expires_at<=now_ts)
  ORDER BY created_at,id LIMIT 20 FOR UPDATE
 LOOP
  IF c.attempts>=10 THEN
   INSERT INTO mirv_agent.command_events(org_id,agent_id,command_id,from_state,to_state,actor_type,details)
   VALUES(ar.org_id,ar.agent_id,c.id,c.state,'expired','system',jsonb_build_object('reason','attempts_exhausted'));
   UPDATE mirv_agent.commands SET state='expired',version=version+1,updated_at=now_ts WHERE id=c.id;
   CONTINUE;
  END IF;
  tok:=encode(sha256(convert_to(gen_random_uuid()::text||gen_random_uuid()::text||c.id::text,'UTF8')),'hex');
  tokdig:=sha256(convert_to(tok,'UTF8'));
  UPDATE mirv_agent.commands SET state='delivered',lease_token_digest=tokdig,lease_expires_at=now_ts+interval '5 minutes',
   attempts=attempts+1,version=version+1,updated_at=now_ts WHERE id=c.id;
  INSERT INTO mirv_agent.command_events(org_id,agent_id,command_id,from_state,to_state,actor_type,details)
  VALUES(ar.org_id,ar.agent_id,c.id,c.state,'delivered','system',jsonb_build_object('attempt',c.attempts+1));
  cmds:=cmds||jsonb_build_array(jsonb_build_object('command_id',c.id,'kind',c.kind,'reason',c.reason,'lease_token',tok,
   'lease_expires_at',now_ts+interval '5 minutes','expires_at',c.expires_at,'payload',c.payload));
 END LOOP;
 IF p_since=ar.config_revision AND jsonb_array_length(cmds)=0 THEN RETURN NULL; END IF;
 sched:=mirv_agent.effective_schedule(ar.agent_id);
 RETURN jsonb_build_object('config_revision',ar.config_revision,'server_time',now_ts,'schedule',sched,'commands',cmds,'update',NULL,
  'limits',jsonb_build_object('poll_seconds',60,'snapshot_bytes',4194304,'queue_bytes',67108864,'result_bytes',65536));
 END
$$;
CREATE FUNCTION mirv_agent.command_lease_check(p_org uuid,p_agent uuid,p_id uuid,p_lease text,p_lock boolean) RETURNS mirv_agent.commands
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE c mirv_agent.commands%ROWTYPE; d bytea;
 BEGIN
 IF p_id IS NULL OR p_lease IS NULL OR length(p_lease) NOT BETWEEN 1 AND 256 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_lock THEN SELECT * INTO c FROM mirv_agent.commands WHERE id=p_id AND org_id=p_org AND agent_id=p_agent FOR UPDATE;
 ELSE SELECT * INTO c FROM mirv_agent.commands WHERE id=p_id AND org_id=p_org AND agent_id=p_agent; END IF;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 d:=sha256(convert_to(p_lease,'UTF8'));
 IF c.lease_token_digest IS NULL OR c.lease_token_digest<>d THEN RAISE EXCEPTION 'stale lease' USING ERRCODE='M0015'; END IF;
 IF c.state IN ('canceled','expired','superseded') OR c.cancel_requested THEN RAISE EXCEPTION 'command unavailable' USING ERRCODE='M0015'; END IF;
 IF c.lease_expires_at IS NOT NULL AND c.lease_expires_at<=clock_timestamp() AND c.state NOT IN ('succeeded','failed') THEN RAISE EXCEPTION 'stale lease' USING ERRCODE='M0015'; END IF;
 RETURN c;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.agent_config(bytea,integer),mirv_agent.command_lease_check(uuid,uuid,uuid,text,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.agent_config(bytea,integer) TO mirv_runtime;
CREATE FUNCTION mirv_agent.command_ack(p_digest bytea,p_id uuid,p_lease text,p_accepted boolean,p_reason text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE ar record; c mirv_agent.commands%ROWTYPE; now_ts timestamptz:=clock_timestamp(); new_state text;
 BEGIN
 SELECT * INTO ar FROM mirv_agent.agent_auth(p_digest);
 IF NOT FOUND THEN RAISE EXCEPTION 'invalid credential' USING ERRCODE='M0031'; END IF;
 IF ar.org_archived THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 IF p_accepted IS NULL OR length(coalesce(p_reason,''))>512 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 PERFORM mirv_agent.agent_touch(p_digest);
 c:=mirv_agent.command_lease_check(ar.org_id,ar.agent_id,p_id,p_lease,true);
 IF p_accepted THEN
  IF c.state='accepted' THEN RETURN jsonb_build_object('command_id',c.id,'state',c.state,'replayed',true); END IF;
  IF c.state<>'delivered' THEN RAISE EXCEPTION 'invalid transition' USING ERRCODE='M0014'; END IF;
  new_state:='accepted';
 ELSE
  IF c.state NOT IN ('delivered','accepted','running') THEN RAISE EXCEPTION 'invalid transition' USING ERRCODE='M0014'; END IF;
  new_state:='canceled';
 END IF;
 UPDATE mirv_agent.commands SET state=new_state,cancel_requested=CASE WHEN new_state='canceled' THEN true ELSE cancel_requested END,
  version=version+1,updated_at=now_ts WHERE id=c.id;
 INSERT INTO mirv_agent.command_events(org_id,agent_id,command_id,from_state,to_state,actor_type,actor_id,details)
 VALUES(ar.org_id,ar.agent_id,c.id,c.state,new_state,'agent',ar.agent_id,jsonb_build_object('reason',coalesce(p_reason,'')));
 PERFORM mirv_agent.record_event(ar.org_id,ar.agent_id,'agent',ar.agent_id,'command.'||new_state,'agent_command',c.id,jsonb_build_object('kind',c.kind));
 PERFORM mirv_agent.record_audit(ar.org_id,'agent',ar.agent_id,'command.'||new_state,'agent_command',c.id,jsonb_build_object('kind',c.kind));
 RETURN jsonb_build_object('command_id',c.id,'state',new_state,'replayed',false);
 END
$$;
CREATE FUNCTION mirv_agent.command_status(p_digest bytea,p_id uuid,p_lease text,p_state text,p_progress jsonb)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE ar record; c mirv_agent.commands%ROWTYPE; now_ts timestamptz:=clock_timestamp();
 BEGIN
 SELECT * INTO ar FROM mirv_agent.agent_auth(p_digest);
 IF NOT FOUND THEN RAISE EXCEPTION 'invalid credential' USING ERRCODE='M0031'; END IF;
 IF ar.org_archived THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 IF p_state IS NULL OR p_state NOT IN ('accepted','running','succeeded','failed','canceled')
  OR (p_progress IS NOT NULL AND (jsonb_typeof(p_progress)<>'object' OR octet_length(p_progress::text)>4096))
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 PERFORM mirv_agent.agent_touch(p_digest);
 c:=mirv_agent.command_lease_check(ar.org_id,ar.agent_id,p_id,p_lease,true);
 IF c.state IN ('queued','delivered') THEN RAISE EXCEPTION 'ack required' USING ERRCODE='M0014'; END IF;
 IF c.state IN ('succeeded','failed') THEN
  IF c.state=p_state THEN RETURN jsonb_build_object('command_id',c.id,'state',c.state,'replayed',true); END IF;
  RAISE EXCEPTION 'invalid transition' USING ERRCODE='M0014'; END IF;
 IF c.state='accepted' AND p_state='running' OR c.state='running' AND p_state='running' OR c.state='accepted' AND p_state='accepted' THEN NULL;
 ELSIF c.state IN ('accepted','running') AND p_state IN ('succeeded','failed','canceled') THEN NULL;
 ELSE RAISE EXCEPTION 'invalid transition' USING ERRCODE='M0014'; END IF;
 UPDATE mirv_agent.commands SET state=p_state,version=version+1,updated_at=now_ts WHERE id=c.id;
 INSERT INTO mirv_agent.command_events(org_id,agent_id,command_id,from_state,to_state,actor_type,actor_id,details)
 VALUES(ar.org_id,ar.agent_id,c.id,c.state,p_state,'agent',ar.agent_id,jsonb_build_object('progress',coalesce(p_progress,'{}'::jsonb)));
 PERFORM mirv_agent.record_event(ar.org_id,ar.agent_id,'agent',ar.agent_id,'command.'||p_state,'agent_command',c.id,jsonb_build_object('kind',c.kind));
 IF p_state IN ('succeeded','failed','canceled') THEN
  PERFORM mirv_agent.record_audit(ar.org_id,'agent',ar.agent_id,'command.'||p_state,'agent_command',c.id,jsonb_build_object('kind',c.kind));
 END IF;
 RETURN jsonb_build_object('command_id',c.id,'state',p_state,'replayed',false);
 END
$$;
CREATE FUNCTION mirv_agent.command_result_valid(p_kind text,p_result jsonb) RETURNS boolean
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
CREATE FUNCTION mirv_agent.command_result(p_digest bytea,p_id uuid,p_lease text,p_state text,p_result jsonb,p_error_code text,p_error_message text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE ar record; c mirv_agent.commands%ROWTYPE; now_ts timestamptz:=clock_timestamp();
 BEGIN
 SELECT * INTO ar FROM mirv_agent.agent_auth(p_digest);
 IF NOT FOUND THEN RAISE EXCEPTION 'invalid credential' USING ERRCODE='M0031'; END IF;
 IF ar.org_archived THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 IF p_state IS NULL OR p_state NOT IN ('succeeded','failed','canceled')
  OR (p_result IS NOT NULL AND (jsonb_typeof(p_result)<>'object' OR octet_length(p_result::text)>65536))
  OR length(coalesce(p_error_code,''))>64 OR (coalesce(p_error_code,'')<>'' AND p_error_code !~ '^[a-z0-9_.-]{1,64}$')
  OR length(coalesce(p_error_message,''))>512
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 PERFORM mirv_agent.agent_touch(p_digest);
 c:=mirv_agent.command_lease_check(ar.org_id,ar.agent_id,p_id,p_lease,true);
 IF p_state='succeeded' AND NOT mirv_agent.command_result_valid(c.kind,p_result)
 THEN RAISE EXCEPTION 'invalid command result' USING ERRCODE='22023'; END IF;
 IF c.state IN ('succeeded','failed','canceled') THEN
  IF c.state=p_state AND c.result IS NOT DISTINCT FROM p_result AND c.error_code IS NOT DISTINCT FROM nullif(p_error_code,'') AND c.error_message IS NOT DISTINCT FROM nullif(p_error_message,'')
  THEN RETURN jsonb_build_object('command_id',c.id,'state',c.state,'replayed',true);
  ELSE RAISE EXCEPTION 'result conflict' USING ERRCODE='M0035'; END IF;
 END IF;
 IF c.state NOT IN ('accepted','running') THEN RAISE EXCEPTION 'ack required' USING ERRCODE='M0014'; END IF;
 UPDATE mirv_agent.commands SET state=p_state,result=p_result,error_code=nullif(p_error_code,''),error_message=nullif(p_error_message,''),
  lease_expires_at=NULL,version=version+1,updated_at=now_ts WHERE id=c.id;
 INSERT INTO mirv_agent.command_events(org_id,agent_id,command_id,from_state,to_state,actor_type,actor_id,details)
 VALUES(ar.org_id,ar.agent_id,c.id,c.state,p_state,'agent',ar.agent_id,jsonb_build_object('error_code',nullif(p_error_code,'')));
 PERFORM mirv_agent.record_event(ar.org_id,ar.agent_id,'agent',ar.agent_id,'command.result.'||p_state,'agent_command',c.id,jsonb_build_object('kind',c.kind,'error_code',nullif(p_error_code,'')));
 PERFORM mirv_agent.record_audit(ar.org_id,'agent',ar.agent_id,'command.result.'||p_state,'agent_command',c.id,jsonb_build_object('kind',c.kind,'error_code',nullif(p_error_code,'')));
 RETURN jsonb_build_object('command_id',c.id,'state',p_state,'replayed',false);
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.command_result_valid(text,jsonb),mirv_agent.command_ack(bytea,uuid,text,boolean,text),mirv_agent.command_status(bytea,uuid,text,text,jsonb),mirv_agent.command_result(bytea,uuid,text,text,jsonb,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.command_ack(bytea,uuid,text,boolean,text),mirv_agent.command_status(bytea,uuid,text,text,jsonb),mirv_agent.command_result(bytea,uuid,text,text,jsonb,text,text) TO mirv_runtime;
CREATE FUNCTION mirv_agent.agent_list_json(p_agent uuid) RETURNS jsonb
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE result jsonb;
 BEGIN
 SELECT mirv_agent.core_json(a.id)||jsonb_build_object(
  'group',(SELECT jsonb_build_object('id',g.id,'name',g.name) FROM mirv_agent.group_members gm JOIN mirv_agent.groups g ON g.id=gm.group_id WHERE gm.agent_id=a.id),
  'last_inventory_at',(SELECT max(s.received_at) FROM mirv_agent.snapshots s WHERE s.org_id=a.org_id AND s.agent_id=a.id),
  'next_inventory_at',(SELECT min(c.deliver_after) FROM mirv_agent.commands c WHERE c.org_id=a.org_id AND c.agent_id=a.id AND c.state='queued'),
  'queue_size',(SELECT count(*) FROM mirv_agent.commands c WHERE c.org_id=a.org_id AND c.agent_id=a.id AND c.state IN ('queued','delivered','accepted','running')))
 INTO result
 FROM mirv_agent.agents a WHERE a.id=p_agent;
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_agent.agents_list(p_token bytea,p_org uuid,p_status text,p_os text,p_group uuid,p_query text,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_status IS NULL OR p_status NOT IN ('','online','degraded','offline','never_seen') OR p_os IS NULL OR length(p_os)>128
  OR p_query IS NULL OR length(p_query)>255 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(mirv_agent.agent_list_json(x.id) ORDER BY x.hostname,x.id),'[]'::jsonb) FROM (
  SELECT a.id,a.hostname FROM mirv_agent.agents a
  WHERE (p_org IS NULL OR a.org_id=p_org) AND mirv_dir.org_role(actor,a.org_id) IS NOT NULL
   AND (p_status='' OR (CASE WHEN a.last_seen_at IS NULL THEN 'never_seen' WHEN a.last_seen_at>=clock_timestamp()-interval '120 seconds' THEN 'online'
     WHEN a.last_seen_at>=clock_timestamp()-interval '600 seconds' THEN 'degraded' ELSE 'offline' END)=p_status)
   AND (p_os='' OR a.os=p_os)
   AND (p_group IS NULL OR EXISTS(SELECT 1 FROM mirv_agent.group_members gm WHERE gm.agent_id=a.id AND gm.group_id=p_group))
   AND (p_query='' OR strpos(lower(a.hostname||' '||a.os||' '||a.agent_version),lower(p_query))>0)
  ORDER BY a.hostname,a.id LIMIT 100 OFFSET p_offset
 ) x);
 END
$$;
CREATE FUNCTION mirv_agent.agent_detail(p_token bytea,p_id uuid)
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
  'pending_commands',(SELECT coalesce(jsonb_agg(mirv_agent.command_json(c.id) ORDER BY c.created_at,c.id),'[]'::jsonb) FROM mirv_agent.commands c WHERE c.org_id=a.org_id AND c.agent_id=a.id AND c.state IN ('queued','delivered','accepted','running')),
  'latest_snapshot',(SELECT jsonb_build_object('sample_id',s.sample_id,'snapshot_id',s.id,'collected_at',s.collected_at,'received_at',s.received_at,'summary',s.summary,'content_sha256',encode(s.content_sha256,'hex')) FROM mirv_agent.snapshots s WHERE s.org_id=a.org_id AND s.agent_id=a.id ORDER BY s.collected_at DESC,s.id LIMIT 1),
  'versions',(SELECT coalesce(jsonb_agg(jsonb_build_object('version',v.agent_version,'collector_version',v.collector_version,'at',v.received_at) ORDER BY v.received_at DESC),'[]'::jsonb) FROM (SELECT DISTINCT ON (s.agent_version) s.agent_version,s.collector_version,s.received_at FROM mirv_agent.snapshots s WHERE s.agent_id=a.id ORDER BY s.agent_version,s.received_at DESC LIMIT 20) v));
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_agent.agent_history(p_token bytea,p_id uuid,p_offset integer)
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
   SELECT jsonb_build_object('kind','command','id',ce.id,'command_id',ce.command_id,'action',ce.to_state,'actor_type',ce.actor_type,'actor_id',ce.actor_id,'details',ce.details,'occurred_at',ce.occurred_at) x
   FROM mirv_agent.command_events ce WHERE ce.org_id=a.org_id AND ce.agent_id=a.id
   UNION ALL
   SELECT jsonb_build_object('kind','snapshot','id',s.id,'action','snapshot.'||s.source,'details',jsonb_build_object('sample_id',s.sample_id,'os',s.agent_version),'occurred_at',s.received_at) x
   FROM mirv_agent.snapshots s WHERE s.org_id=a.org_id AND s.agent_id=a.id
  ) u ORDER BY x->>'occurred_at' DESC LIMIT 100 OFFSET p_offset
 ) q);
 END
$$;
CREATE FUNCTION mirv_agent.agents_overview(p_token bytea,p_org uuid)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; inst boolean;
 BEGIN
 SELECT id,instance_admin INTO actor,inst FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 RETURN jsonb_build_object(
  'total',(SELECT count(*) FROM mirv_agent.agents a WHERE (p_org IS NULL OR a.org_id=p_org) AND mirv_dir.org_role(actor,a.org_id) IS NOT NULL),
  'by_status',(SELECT coalesce(jsonb_object_agg(st,count),'{}'::jsonb) FROM (
    SELECT CASE WHEN a.last_seen_at IS NULL THEN 'never_seen' WHEN a.last_seen_at>=clock_timestamp()-interval '120 seconds' THEN 'online'
     WHEN a.last_seen_at>=clock_timestamp()-interval '600 seconds' THEN 'degraded' ELSE 'offline' END st,count(*) count
    FROM mirv_agent.agents a WHERE (p_org IS NULL OR a.org_id=p_org) AND mirv_dir.org_role(actor,a.org_id) IS NOT NULL GROUP BY 1) q),
  'by_version',(SELECT coalesce(jsonb_agg(jsonb_build_object('version',version,'count',count) ORDER BY count DESC),'[]'::jsonb) FROM (
    SELECT a.agent_version version,count(*) count FROM mirv_agent.agents a WHERE (p_org IS NULL OR a.org_id=p_org) AND mirv_dir.org_role(actor,a.org_id) IS NOT NULL GROUP BY 1) q),
  'recent_problems',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',d.id,'org_id',d.org_id,'kind',d.kind,'severity',d.severity,'observation_id',d.observation_id,'created_at',d.created_at) ORDER BY d.created_at DESC),'[]'::jsonb) FROM (
    SELECT * FROM mirv_agent.discrepancies d WHERE d.status='open' AND (p_org IS NULL OR d.org_id=p_org) AND mirv_dir.org_role(actor,d.org_id) IS NOT NULL ORDER BY created_at DESC LIMIT 20) d));
 END
$$;
CREATE FUNCTION mirv_agent.command_json(p_id uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT jsonb_build_object('id',c.id,'command_id',c.id,'org_id',c.org_id,'agent_id',c.agent_id,'kind',c.kind,'reason',c.reason,
  'payload',c.payload,'state',c.state,'lease_expires_at',c.lease_expires_at,'expires_at',c.expires_at,
  'cancel_requested',c.cancel_requested,'deliver_after',c.deliver_after,'requested_by',c.requested_by,'batch_id',c.batch_id,
  'schedule_id',c.schedule_id,'scheduled_for',c.scheduled_for,'attempts',c.attempts,'result',c.result,
  'error_code',c.error_code,'error_message',c.error_message,'created_at',c.created_at,'updated_at',c.updated_at,'version',c.version)
 FROM mirv_agent.commands c WHERE c.id=p_id
$$;
CREATE FUNCTION mirv_agent.command_payload_valid(p_kind text,p_payload jsonb) RETURNS boolean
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
CREATE FUNCTION mirv_agent.commands_list(p_token bytea,p_org uuid,p_agent uuid,p_state text,p_kind text,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_state IS NULL OR p_state NOT IN ('','queued','delivered','accepted','running','succeeded','failed','canceled','expired','superseded')
  OR p_kind IS NULL OR p_kind NOT IN ('','inventory','config','diagnostics','update')
  OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(mirv_agent.command_json(c.id) ORDER BY c.created_at DESC,c.id),'[]'::jsonb) FROM (
  SELECT c.id,c.created_at FROM mirv_agent.commands c
  WHERE (p_org IS NULL OR c.org_id=p_org) AND (p_agent IS NULL OR c.agent_id=p_agent)
   AND mirv_dir.org_role(actor,c.org_id) IS NOT NULL
   AND (p_state='' OR c.state=p_state) AND (p_kind='' OR c.kind=p_kind)
  ORDER BY c.created_at DESC,c.id LIMIT 100 OFFSET p_offset) c);
 END
$$;
CREATE FUNCTION mirv_agent.command_detail(p_token bytea,p_id uuid)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; c mirv_agent.commands%ROWTYPE;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR p_id IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO c FROM mirv_agent.commands WHERE id=p_id;
 IF NOT FOUND OR mirv_dir.org_role(actor,c.org_id) IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 RETURN mirv_agent.command_json(c.id)||jsonb_build_object('events',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',e.id,'from_state',e.from_state,'to_state',e.to_state,'actor_type',e.actor_type,'actor_id',e.actor_id,'details',e.details,'occurred_at',e.occurred_at) ORDER BY e.occurred_at,e.id),'[]'::jsonb) FROM mirv_agent.command_events e WHERE e.org_id=c.org_id AND e.command_id=c.id));
 END
$$;
CREATE FUNCTION mirv_agent.command_create(p_token bytea,p_agent uuid,p_kind text,p_reason text,p_payload jsonb,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_agent.agents%ROWTYPE; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; cid uuid; archived timestamptz;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_agent IS NULL OR p_kind IS NULL OR p_kind NOT IN ('inventory','config','diagnostics','update')
  OR p_reason IS NULL OR p_reason NOT IN ('manual','bulk') OR NOT mirv_agent.command_payload_valid(p_kind,coalesce(p_payload,'{}'::jsonb))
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
  THEN RAISE EXCEPTION 'invalid update command' USING ERRCODE='M0014'; END IF;
 END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.command.create',p_agent,p_kind,p_reason,coalesce(p_payload,'{}'::jsonb))::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.command.create' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF (SELECT count(*) FROM mirv_agent.commands c WHERE c.org_id=a.org_id AND c.agent_id=a.id AND c.state IN ('queued','delivered','accepted','running'))>=50
 THEN RAISE EXCEPTION 'queue limit' USING ERRCODE='M0014'; END IF;
 cid:=mirv_agent.new_command(a.org_id,a.id,p_kind,p_reason,coalesce(p_payload,'{}'::jsonb),actor,NULL,NULL,NULL,clock_timestamp()+interval '24 hours',clock_timestamp());
 result:=mirv_agent.command_json(cid);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,a.org_id,'agent.command.create',p_key,fp,result);
 PERFORM mirv_agent.record_audit(a.org_id,'user',actor,'agent.command.create','agent_command',cid,jsonb_build_object('agent_id',a.id,'kind',p_kind));
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_agent.command_cancel(p_token bytea,p_id uuid,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; c mirv_agent.commands%ROWTYPE; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR p_id IS NULL OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO c FROM mirv_agent.commands WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,c.org_id);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.command.cancel',p_id)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.command.cancel' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF c.state NOT IN ('queued','delivered','accepted','running') THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 UPDATE mirv_agent.commands SET cancel_requested=true,version=version+1,updated_at=clock_timestamp() WHERE id=p_id;
 result:=mirv_agent.command_json(p_id);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,c.org_id,'agent.command.cancel',p_key,fp,result);
 PERFORM mirv_agent.record_event(c.org_id,c.agent_id,'user',actor,'agent.command.cancel_requested','agent_command',p_id,'{}');
 PERFORM mirv_agent.record_audit(c.org_id,'user',actor,'agent.command.cancel_requested','agent_command',p_id,jsonb_build_object('agent_id',c.agent_id));
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_agent.commands_bulk(p_token bytea,p_org uuid,p_agents uuid[],p_kind text,p_reason text,p_payload jsonb,p_jitter integer,p_expires timestamptz,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; batch uuid:=gen_random_uuid();
  aid uuid; a mirv_agent.agents%ROWTYPE; cid uuid; ids uuid[]; cmds jsonb:='[]'::jsonb; now_ts timestamptz:=clock_timestamp(); jit integer; archived timestamptz;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT array_agg(distinct x ORDER BY x) INTO ids FROM unnest(p_agents) x;
 IF p_org IS NULL OR ids IS NULL OR cardinality(ids) NOT BETWEEN 1 AND 100 OR cardinality(ids)<>coalesce(cardinality(p_agents),0)
  OR p_kind IS NULL OR p_kind NOT IN ('inventory','config','diagnostics')
  OR p_reason IS NULL OR p_reason<>'bulk' OR NOT mirv_agent.command_payload_valid(p_kind,coalesce(p_payload,'{}'::jsonb))
  OR p_jitter IS NULL OR p_jitter NOT BETWEEN 0 AND 3600
  OR (p_expires IS NOT NULL AND p_expires<=now_ts) OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 role_name:=mirv_dir.org_role(actor,p_org);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT archived_at INTO archived FROM mirv.organizations WHERE id=p_org;
 IF archived IS NOT NULL THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.command.bulk',p_org,ids,p_kind,p_reason,coalesce(p_payload,'{}'::jsonb),p_jitter,p_expires)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.command.bulk' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 FOREACH aid IN ARRAY ids LOOP
  SELECT * INTO a FROM mirv_agent.agents WHERE id=aid AND org_id=p_org;
  IF NOT FOUND OR a.archived_at IS NOT NULL OR a.revoked_at IS NOT NULL THEN RAISE EXCEPTION 'invalid agent' USING ERRCODE='M0010'; END IF;
  IF (SELECT count(*) FROM mirv_agent.commands c WHERE c.org_id=p_org AND c.agent_id=aid AND c.state IN ('queued','delivered','accepted','running'))>=50
  THEN RAISE EXCEPTION 'queue limit' USING ERRCODE='M0014'; END IF;
  jit:=CASE WHEN p_jitter>0 THEN abs(('x'||substr(md5(aid::text||batch::text||p_key),1,8))::bit(32)::int)%(p_jitter+1) ELSE 0 END;
  cid:=mirv_agent.new_command(p_org,aid,p_kind,'bulk',coalesce(p_payload,'{}'::jsonb),actor,batch,NULL,NULL,p_expires,now_ts+make_interval(secs=>jit));
  PERFORM mirv_agent.record_event(p_org,aid,'user',actor,'agent.command.create','agent_command',cid,jsonb_build_object('batch_id',batch,'kind',p_kind));
  cmds:=cmds||jsonb_build_array(mirv_agent.command_json(cid));
 END LOOP;
 result:=jsonb_build_object('batch_id',batch,'commands',cmds);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,p_org,'agent.command.bulk',p_key,fp,result);
 PERFORM mirv_agent.record_audit(p_org,'user',actor,'agent.command.bulk','agent_batch',batch,jsonb_build_object('kind',p_kind,'count',cardinality(ids)));
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_agent.commands_cancel_bulk(p_token bytea,p_ids uuid[],p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; cid uuid; c mirv_agent.commands%ROWTYPE; role_name text; org0 uuid; ids uuid[]; out jsonb:='[]'::jsonb;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT array_agg(distinct x ORDER BY x) INTO ids FROM unnest(p_ids) x;
 IF ids IS NULL OR cardinality(ids) NOT BETWEEN 1 AND 100 OR cardinality(ids)<>coalesce(cardinality(p_ids),0)
  OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.command.cancel_bulk',ids)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.command.cancel_bulk' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 FOREACH cid IN ARRAY ids LOOP
  SELECT * INTO c FROM mirv_agent.commands WHERE id=cid FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
  role_name:=mirv_dir.org_role(actor,c.org_id);
  IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
  IF org0 IS NULL THEN org0:=c.org_id; ELSIF org0<>c.org_id THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  IF c.state NOT IN ('queued','delivered','accepted','running') THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
  UPDATE mirv_agent.commands SET cancel_requested=true,version=version+1,updated_at=clock_timestamp() WHERE id=cid;
  out:=out||jsonb_build_array(mirv_agent.command_json(cid));
  PERFORM mirv_agent.record_event(c.org_id,c.agent_id,'user',actor,'agent.command.cancel_requested','agent_command',cid,'{}');
 END LOOP;
 result:=jsonb_build_object('commands',out);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,org0,'agent.command.cancel_bulk',p_key,fp,result);
 PERFORM mirv_agent.record_audit(org0,'user',actor,'agent.command.cancel_bulk','agent_batch',NULL,jsonb_build_object('count',cardinality(ids)));
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.agent_list_json(uuid),mirv_agent.agents_list(bytea,uuid,text,text,uuid,text,integer),mirv_agent.agent_detail(bytea,uuid),mirv_agent.agent_history(bytea,uuid,integer),mirv_agent.agents_overview(bytea,uuid),mirv_agent.command_json(uuid),mirv_agent.command_payload_valid(text,jsonb),mirv_agent.commands_list(bytea,uuid,uuid,text,text,integer),mirv_agent.command_detail(bytea,uuid),mirv_agent.command_create(bytea,uuid,text,text,jsonb,text),mirv_agent.command_cancel(bytea,uuid,text),mirv_agent.commands_bulk(bytea,uuid,uuid[],text,text,jsonb,integer,timestamptz,text),mirv_agent.commands_cancel_bulk(bytea,uuid[],text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.agents_list(bytea,uuid,text,text,uuid,text,integer),mirv_agent.agent_detail(bytea,uuid),mirv_agent.agent_history(bytea,uuid,integer),mirv_agent.agents_overview(bytea,uuid),mirv_agent.commands_list(bytea,uuid,uuid,text,text,integer),mirv_agent.command_detail(bytea,uuid),mirv_agent.command_create(bytea,uuid,text,text,jsonb,text),mirv_agent.command_cancel(bytea,uuid,text),mirv_agent.commands_bulk(bytea,uuid,uuid[],text,text,jsonb,integer,timestamptz,text),mirv_agent.commands_cancel_bulk(bytea,uuid[],text) TO mirv_runtime;
CREATE FUNCTION mirv_agent.group_json(p_id uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT jsonb_build_object('id',g.id,'org_id',g.org_id,'name',g.name,'description',g.description,'version',g.version,
  'archived_at',g.archived_at,'created_at',g.created_at,'updated_at',g.updated_at,
  'members',(SELECT coalesce(jsonb_agg(jsonb_build_object('agent_id',a.id,'hostname',a.hostname,'os',a.os,'arch',a.arch,'status',CASE WHEN a.last_seen_at IS NULL THEN 'never_seen' WHEN a.last_seen_at>=clock_timestamp()-interval '120 seconds' THEN 'online' WHEN a.last_seen_at>=clock_timestamp()-interval '600 seconds' THEN 'degraded' ELSE 'offline' END,'added_at',gm.added_at) ORDER BY a.hostname,a.id),'[]'::jsonb)
   FROM mirv_agent.group_members gm JOIN mirv_agent.agents a ON a.id=gm.agent_id AND a.org_id=gm.org_id WHERE gm.group_id=g.id))
 FROM mirv_agent.groups g WHERE g.id=p_id
$$;
CREATE FUNCTION mirv_agent.groups_list(p_token bytea,p_org uuid,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(mirv_agent.group_json(g.id) ORDER BY g.name,g.id),'[]'::jsonb) FROM (
  SELECT g.id,g.name FROM mirv_agent.groups g WHERE g.archived_at IS NULL AND (p_org IS NULL OR g.org_id=p_org) AND mirv_dir.org_role(actor,g.org_id) IS NOT NULL
  ORDER BY g.name,g.id LIMIT 100 OFFSET p_offset) g);
 END
$$;
CREATE FUNCTION mirv_agent.group_detail(p_token bytea,p_id uuid)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; g mirv_agent.groups%ROWTYPE;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR p_id IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO g FROM mirv_agent.groups WHERE id=p_id;
 IF NOT FOUND OR mirv_dir.org_role(actor,g.org_id) IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 RETURN mirv_agent.group_json(g.id);
 END
$$;
CREATE FUNCTION mirv_agent.group_create(p_token bytea,p_org uuid,p_name text,p_desc text,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; gid uuid; archived timestamptz;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NULL OR p_name IS NULL OR length(btrim(p_name)) NOT BETWEEN 1 AND 100 OR p_desc IS NULL OR length(p_desc)>4000
  OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 role_name:=mirv_dir.org_role(actor,p_org);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT archived_at INTO archived FROM mirv.organizations WHERE id=p_org;
 IF archived IS NOT NULL THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.group.create',p_org,btrim(p_name),p_desc)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.group.create' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 INSERT INTO mirv_agent.groups(org_id,name,description) VALUES(p_org,btrim(p_name),p_desc) RETURNING id INTO gid;
 result:=mirv_agent.group_json(gid);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,p_org,'agent.group.create',p_key,fp,result);
 PERFORM mirv_agent.record_audit(p_org,'user',actor,'agent.group.create','agent_group',gid,jsonb_build_object('name',btrim(p_name)));
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_agent.group_write(p_token bytea,p_id uuid,p_action text,p_name text,p_desc text,p_version integer,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; g mirv_agent.groups%ROWTYPE; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_action IS NULL OR p_action NOT IN ('update','delete') OR p_version IS NULL OR p_version NOT BETWEEN 1 AND 2147483646
  OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO g FROM mirv_agent.groups WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,g.org_id);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF g.archived_at IS NOT NULL THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 IF p_action='update' AND (p_name IS NULL OR length(btrim(p_name)) NOT BETWEEN 1 AND 100 OR p_desc IS NULL OR length(p_desc)>4000)
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.group.write',p_id,p_action,coalesce(btrim(p_name),''),coalesce(p_desc,''),p_version)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.group.write' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF g.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF p_action='update' THEN
  UPDATE mirv_agent.groups SET name=btrim(p_name),description=p_desc,version=version+1,updated_at=clock_timestamp() WHERE id=p_id;
 ELSE
  DELETE FROM mirv_agent.group_members WHERE group_id=p_id;
  UPDATE mirv_agent.groups SET archived_at=clock_timestamp(),version=version+1,updated_at=clock_timestamp() WHERE id=p_id;
 END IF;
 result:=mirv_agent.group_json(p_id);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,g.org_id,'agent.group.write',p_key,fp,result);
 PERFORM mirv_agent.record_audit(g.org_id,'user',actor,'agent.group.'||p_action,'agent_group',p_id,jsonb_build_object('name',coalesce(btrim(p_name),g.name)));
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_agent.group_member(p_token bytea,p_group uuid,p_agent uuid,p_action text,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; g mirv_agent.groups%ROWTYPE; a mirv_agent.agents%ROWTYPE; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_group IS NULL OR p_agent IS NULL OR p_action IS NULL OR p_action NOT IN ('add','remove')
  OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO g FROM mirv_agent.groups WHERE id=p_group FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,g.org_id);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF g.archived_at IS NOT NULL THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 SELECT * INTO a FROM mirv_agent.agents WHERE id=p_agent AND org_id=g.org_id;
 IF NOT FOUND OR a.archived_at IS NOT NULL OR a.revoked_at IS NOT NULL THEN RAISE EXCEPTION 'invalid agent' USING ERRCODE='M0010'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.group.member',p_group,p_agent,p_action)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.group.member' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF p_action='add' THEN
  IF EXISTS(SELECT 1 FROM mirv_agent.group_members gm WHERE gm.agent_id=p_agent AND gm.group_id<>p_group) THEN RAISE EXCEPTION 'agent already grouped' USING ERRCODE='M0014'; END IF;
  INSERT INTO mirv_agent.group_members(agent_id,org_id,group_id) VALUES(p_agent,g.org_id,p_group) ON CONFLICT(agent_id) DO NOTHING;
 ELSE
  DELETE FROM mirv_agent.group_members WHERE agent_id=p_agent AND group_id=p_group;
  IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 END IF;
 UPDATE mirv_agent.groups SET version=version+1,updated_at=clock_timestamp() WHERE id=p_group;
 result:=mirv_agent.group_json(p_group);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,g.org_id,'agent.group.member',p_key,fp,result);
 PERFORM mirv_agent.record_event(g.org_id,p_agent,'user',actor,'agent.group.member.'||p_action,'agent_group',p_group,jsonb_build_object('agent_id',p_agent));
 PERFORM mirv_agent.record_audit(g.org_id,'user',actor,'agent.group.member.'||p_action,'agent_group',p_group,jsonb_build_object('agent_id',p_agent));
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.group_json(uuid),mirv_agent.groups_list(bytea,uuid,integer),mirv_agent.group_detail(bytea,uuid),mirv_agent.group_create(bytea,uuid,text,text,text),mirv_agent.group_write(bytea,uuid,text,text,text,integer,text),mirv_agent.group_member(bytea,uuid,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.groups_list(bytea,uuid,integer),mirv_agent.group_detail(bytea,uuid),mirv_agent.group_create(bytea,uuid,text,text,text),mirv_agent.group_write(bytea,uuid,text,text,text,integer,text),mirv_agent.group_member(bytea,uuid,uuid,text,text) TO mirv_runtime;
CREATE FUNCTION mirv_agent.schedule_json(p_id uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT jsonb_build_object('id',s.id,'scope_type',s.scope_type,'scope_id',s.scope_id,'org_id',s.org_id,'kind',s.kind,
  'interval_seconds',s.interval_seconds,'time_of_day',s.time_of_day,'cron',s.cron_expr,'timezone',s.timezone,
  'jitter_seconds',s.jitter_seconds,'enabled',s.enabled,'version',s.version,'created_by',s.created_by,
  'created_at',s.created_at,'updated_at',s.updated_at)
 FROM mirv_agent.schedules s WHERE s.id=p_id
$$;
CREATE FUNCTION mirv_agent.schedules_list(p_token bytea,p_org uuid,p_scope_type text,p_scope_id uuid,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_scope_type IS NULL OR p_scope_type NOT IN ('','global','org','group','agent')
  OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(mirv_agent.schedule_json(s.id) ORDER BY s.scope_type,s.created_at,s.id),'[]'::jsonb) FROM (
  SELECT s.id,s.scope_type,s.created_at FROM mirv_agent.schedules s
  WHERE (s.scope_type='global' OR mirv_dir.org_role(actor,s.org_id) IS NOT NULL)
   AND (p_org IS NULL OR s.scope_type='global' OR s.org_id=p_org)
   AND (p_scope_type='' OR s.scope_type=p_scope_type) AND (p_scope_id IS NULL OR s.scope_id=p_scope_id)
  ORDER BY s.scope_type,s.created_at,s.id LIMIT 100 OFFSET p_offset) s);
 END
$$;
CREATE FUNCTION mirv_agent.schedule_create(p_token bytea,p_scope_type text,p_scope_id uuid,p_org uuid,p_kind text,p_interval integer,p_time text,p_cron text,p_timezone text,p_jitter integer,p_enabled boolean,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; inst boolean; role_name text; sid uuid; target_scope uuid; target_org uuid; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; archived timestamptz;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id,instance_admin INTO actor,inst FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_scope_type IS NULL OR p_scope_type NOT IN ('global','org','group','agent')
  OR p_kind IS NULL OR p_kind NOT IN ('interval','time','cron') OR p_timezone IS NULL OR length(p_timezone) NOT BETWEEN 1 AND 64
  OR p_jitter IS NULL OR p_jitter NOT BETWEEN 0 AND 3600 OR p_enabled IS NULL
  OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF (p_kind='interval' AND (p_interval IS NULL OR p_interval NOT BETWEEN 1 AND 31536000 OR p_time IS NOT NULL OR p_cron IS NOT NULL))
  OR (p_kind='time' AND (p_time IS NULL OR p_time !~ '^([01][0-9]|2[0-3]):[0-5][0-9]$' OR p_interval IS NOT NULL OR p_cron IS NOT NULL))
  OR (p_kind='cron' AND (p_cron IS NULL OR length(p_cron) NOT BETWEEN 9 AND 100 OR p_interval IS NOT NULL OR p_time IS NOT NULL))
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_scope_type='global' THEN
  IF NOT coalesce(inst,false) OR p_org IS NOT NULL OR p_scope_id IS NOT NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  target_scope:=NULL; target_org:=NULL;
 ELSIF p_scope_type='org' THEN
  IF p_org IS NULL OR (p_scope_id IS NOT NULL AND p_scope_id<>p_org) THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  role_name:=mirv_dir.org_role(actor,p_org);
  IF role_name IS NULL OR role_name NOT IN ('owner','admin') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  target_scope:=p_org; target_org:=p_org;
 ELSIF p_scope_type='group' THEN
  IF p_org IS NULL OR p_scope_id IS NULL OR NOT EXISTS(SELECT 1 FROM mirv_agent.groups g WHERE g.id=p_scope_id AND g.org_id=p_org AND g.archived_at IS NULL)
  THEN RAISE EXCEPTION 'invalid scope' USING ERRCODE='22023'; END IF;
  role_name:=mirv_dir.org_role(actor,p_org);
  IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  target_scope:=p_scope_id; target_org:=p_org;
 ELSE
  IF p_org IS NULL OR p_scope_id IS NULL OR NOT EXISTS(SELECT 1 FROM mirv_agent.agents a WHERE a.id=p_scope_id AND a.org_id=p_org AND a.archived_at IS NULL)
  THEN RAISE EXCEPTION 'invalid scope' USING ERRCODE='22023'; END IF;
  role_name:=mirv_dir.org_role(actor,p_org);
  IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  target_scope:=p_scope_id; target_org:=p_org;
 END IF;
 IF target_org IS NOT NULL THEN
  SELECT archived_at INTO archived FROM mirv.organizations WHERE id=target_org;
  IF archived IS NOT NULL THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.schedule.create',p_scope_type,coalesce(target_scope::text,''),coalesce(target_org::text,''),p_kind,coalesce(p_interval,-1),coalesce(p_time,''),coalesce(p_cron,''),p_timezone,p_jitter,p_enabled)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.schedule.create' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 INSERT INTO mirv_agent.schedules(scope_type,scope_id,org_id,kind,interval_seconds,time_of_day,cron_expr,timezone,jitter_seconds,enabled,created_by)
 VALUES(p_scope_type,target_scope,target_org,p_kind,p_interval,p_time,p_cron,p_timezone,p_jitter,p_enabled,actor) RETURNING id INTO sid;
 result:=mirv_agent.schedule_json(sid);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,target_org,'agent.schedule.create',p_key,fp,result);
 PERFORM mirv_agent.record_audit(target_org,'user',actor,'agent.schedule.create','agent_schedule',sid,jsonb_build_object('scope_type',p_scope_type,'kind',p_kind));
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_agent.schedule_write(p_token bytea,p_id uuid,p_action text,p_fields jsonb,p_version integer,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; inst boolean; s mirv_agent.schedules%ROWTYPE; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb;
  nv_kind text; nv_int integer; nv_time text; nv_cron text; nv_tz text; nv_jitter integer; nv_enabled boolean;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id,instance_admin INTO actor,inst FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_action IS NULL OR p_action NOT IN ('update','delete') OR p_version IS NULL OR p_version NOT BETWEEN 1 AND 2147483646
  OR p_fields IS NULL OR jsonb_typeof(p_fields)<>'object' OR octet_length(p_fields::text)>8192
  OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO s FROM mirv_agent.schedules WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF s.scope_type='global' THEN
  IF NOT coalesce(inst,false) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSIF s.scope_type='org' THEN
  role_name:=mirv_dir.org_role(actor,s.org_id);
  IF role_name IS NULL OR role_name NOT IN ('owner','admin') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSE
  role_name:=mirv_dir.org_role(actor,s.org_id);
  IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 END IF;
 IF p_action='delete' AND p_fields<>'{}'::jsonb THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_action='update' AND EXISTS(SELECT 1 FROM jsonb_object_keys(p_fields) k WHERE k NOT IN ('kind','interval_seconds','time_of_day','cron_expr','timezone','jitter_seconds','enabled')) THEN
  RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_action='update' AND (
  (p_fields ? 'kind' AND (jsonb_typeof(p_fields->'kind')<>'string' OR p_fields->>'kind' NOT IN ('interval','time','cron')))
  OR (p_fields ? 'interval_seconds' AND (jsonb_typeof(p_fields->'interval_seconds')<>'number' OR (p_fields->>'interval_seconds') !~ '^[0-9]{1,8}$'))
  OR (p_fields ? 'time_of_day' AND (jsonb_typeof(p_fields->'time_of_day')<>'string' OR p_fields->>'time_of_day' !~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'))
  OR (p_fields ? 'cron_expr' AND (jsonb_typeof(p_fields->'cron_expr')<>'string' OR length(p_fields->>'cron_expr') NOT BETWEEN 9 AND 100))
  OR (p_fields ? 'timezone' AND (jsonb_typeof(p_fields->'timezone')<>'string' OR length(p_fields->>'timezone') NOT BETWEEN 1 AND 64))
  OR (p_fields ? 'jitter_seconds' AND (jsonb_typeof(p_fields->'jitter_seconds')<>'number' OR (p_fields->>'jitter_seconds') !~ '^[0-9]{1,4}$'))
  OR (p_fields ? 'enabled' AND jsonb_typeof(p_fields->'enabled')<>'boolean')
 ) THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.schedule.write',p_id,p_action,p_fields,p_version)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.schedule.write' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF s.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF p_action='delete' THEN
  DELETE FROM mirv_agent.schedules WHERE id=p_id;
  result:=jsonb_build_object('id',p_id,'deleted',true,'scope_type',s.scope_type,'previous_version',s.version);
 ELSE
  nv_kind:=coalesce(p_fields->>'kind',s.kind);
  nv_int:=CASE WHEN nv_kind='interval' THEN coalesce((p_fields->>'interval_seconds')::integer,s.interval_seconds) ELSE NULL END;
  nv_time:=CASE WHEN nv_kind='time' THEN coalesce(p_fields->>'time_of_day',s.time_of_day) ELSE NULL END;
  nv_cron:=CASE WHEN nv_kind='cron' THEN coalesce(p_fields->>'cron_expr',s.cron_expr) ELSE NULL END;
  nv_tz:=coalesce(p_fields->>'timezone',s.timezone);
  nv_jitter:=coalesce((p_fields->>'jitter_seconds')::integer,s.jitter_seconds);
  nv_enabled:=coalesce((p_fields->>'enabled')::boolean,s.enabled);
  IF nv_kind='interval' AND (nv_int IS NULL OR nv_int NOT BETWEEN 1 AND 31536000) THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  IF nv_kind='time' AND (nv_time IS NULL OR nv_time !~ '^([01][0-9]|2[0-3]):[0-5][0-9]$') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  IF nv_kind='cron' AND (nv_cron IS NULL OR length(nv_cron) NOT BETWEEN 9 AND 100) THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  IF nv_jitter NOT BETWEEN 0 AND 3600 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  UPDATE mirv_agent.schedules SET kind=nv_kind,interval_seconds=nv_int,time_of_day=nv_time,cron_expr=nv_cron,timezone=nv_tz,
   jitter_seconds=nv_jitter,enabled=nv_enabled,version=version+1,updated_at=clock_timestamp() WHERE id=p_id;
  result:=mirv_agent.schedule_json(p_id);
 END IF;
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,s.org_id,'agent.schedule.write',p_key,fp,result);
 PERFORM mirv_agent.record_audit(s.org_id,'user',actor,'agent.schedule.'||p_action,'agent_schedule',p_id,jsonb_build_object('scope_type',s.scope_type));
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.schedule_json(uuid),mirv_agent.schedules_list(bytea,uuid,text,uuid,integer),mirv_agent.schedule_create(bytea,text,uuid,uuid,text,integer,text,text,text,integer,boolean,text),mirv_agent.schedule_write(bytea,uuid,text,jsonb,integer,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.schedules_list(bytea,uuid,text,uuid,integer),mirv_agent.schedule_create(bytea,text,uuid,uuid,text,integer,text,text,text,integer,boolean,text),mirv_agent.schedule_write(bytea,uuid,text,jsonb,integer,text) TO mirv_runtime;
