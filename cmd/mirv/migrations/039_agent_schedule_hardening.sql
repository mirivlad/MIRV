-- Stage 5 hardening: strict CRON validation shared with the agent parser,
-- correct Sunday handling (0 and 7), timezone checks, bounded CRON catch-up
-- after scheduler restart and never_seen semantics before the first poll.
CREATE FUNCTION mirv_agent.cron_valid(p_expr text) RETURNS boolean
 LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog AS $$
 DECLARE parts text[]; part text; base text; step_text text; lo integer; hi integer; step integer;
  field_min integer; field_max integer; i integer; slashes integer; dashes integer;
 BEGIN
 IF p_expr IS NULL OR p_expr='' OR length(p_expr)>128 THEN RETURN false; END IF;
 IF p_expr !~ '^[0-9*/,[:blank:]-]+$' THEN RETURN false; END IF;
 parts:=regexp_split_to_array(regexp_replace(p_expr,'(^[[:blank:]]+)|([[:blank:]]+$)','','g'),'[[:blank:]]+');
 IF cardinality(parts)<>5 THEN RETURN false; END IF;
 FOR i IN 1..5 LOOP
  field_min:=CASE i WHEN 1 THEN 0 WHEN 2 THEN 0 WHEN 3 THEN 1 WHEN 4 THEN 1 ELSE 0 END;
  field_max:=CASE i WHEN 1 THEN 59 WHEN 2 THEN 23 WHEN 3 THEN 31 WHEN 4 THEN 12 ELSE 7 END;
  IF parts[i] IS NULL OR parts[i]='' THEN RETURN false; END IF;
  FOREACH part IN ARRAY string_to_array(parts[i],',') LOOP
   IF part IS NULL OR part='' THEN RETURN false; END IF;
   step_text:=NULL; step:=1;
   slashes:=length(part)-length(replace(part,'/',''));
   IF slashes>1 THEN RETURN false; END IF;
   IF slashes=1 THEN
    base:=split_part(part,'/',1);
    step_text:=split_part(part,'/',2);
    IF base='' OR step_text='' OR step_text !~ '^[0-9]{1,3}$' THEN RETURN false; END IF;
    step:=step_text::integer;
    IF step<1 OR step>field_max-field_min THEN RETURN false; END IF;
   ELSE
    base:=part;
   END IF;
   IF base='*' THEN
    lo:=field_min; hi:=field_max;
   ELSIF position('-' in base)>0 THEN
    dashes:=length(base)-length(replace(base,'-',''));
    IF dashes<>1 THEN RETURN false; END IF;
    IF split_part(base,'-',1) !~ '^[0-9]{1,3}$' OR split_part(base,'-',2) !~ '^[0-9]{1,3}$' THEN RETURN false; END IF;
    lo:=split_part(base,'-',1)::integer; hi:=split_part(base,'-',2)::integer;
    IF lo<field_min OR hi>field_max OR lo>hi THEN RETURN false; END IF;
   ELSE
    IF step_text IS NOT NULL OR base !~ '^[0-9]{1,3}$' THEN RETURN false; END IF;
    lo:=base::integer; hi:=lo;
    IF lo<field_min OR lo>field_max THEN RETURN false; END IF;
   END IF;
  END LOOP;
 END LOOP;
 RETURN true;
 END
$$;
CREATE FUNCTION mirv_agent.timezone_valid(p_tz text) RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
 SELECT p_tz IS NOT NULL AND length(p_tz) BETWEEN 1 AND 64
  AND p_tz<>'Local' AND p_tz !~ '^/' AND position('..' in p_tz)=0
  AND position(chr(92) in p_tz)=0 AND p_tz !~ '[[:space:]]' AND p_tz !~ '[[:cntrl:]]'
  AND EXISTS(SELECT 1 FROM pg_timezone_names WHERE name=p_tz)
$$;
REVOKE ALL ON FUNCTION mirv_agent.cron_valid(text),mirv_agent.timezone_valid(text) FROM PUBLIC;
CREATE OR REPLACE FUNCTION mirv_agent.schedule_validate() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 IF NOT mirv_agent.timezone_valid(NEW.timezone) THEN RAISE EXCEPTION 'invalid timezone' USING ERRCODE='22023'; END IF;
 IF NEW.kind='cron' AND NOT mirv_agent.cron_valid(NEW.cron_expr) THEN RAISE EXCEPTION 'invalid cron' USING ERRCODE='22023'; END IF;
 IF NEW.scope_type='group' AND NOT EXISTS(SELECT 1 FROM mirv_agent.groups g WHERE g.id=NEW.scope_id AND g.org_id=NEW.org_id AND g.archived_at IS NULL) THEN
  RAISE EXCEPTION 'invalid schedule scope' USING ERRCODE='22023';
 END IF;
 IF NEW.scope_type='agent' AND NOT EXISTS(SELECT 1 FROM mirv_agent.agents a WHERE a.id=NEW.scope_id AND a.org_id=NEW.org_id AND a.archived_at IS NULL) THEN
  RAISE EXCEPTION 'invalid schedule scope' USING ERRCODE='22023';
 END IF;
 RETURN NEW;
 END
$$;
CREATE OR REPLACE FUNCTION mirv_agent.cron_match(p_expr text,p_ts timestamptz,p_tz text) RETURNS boolean
 LANGUAGE plpgsql STABLE SET search_path=pg_catalog AS $$
 DECLARE parts text[]; local_ts timestamp; dow integer;
 BEGIN
 IF p_ts IS NULL OR NOT mirv_agent.timezone_valid(p_tz) OR NOT mirv_agent.cron_valid(p_expr) THEN RETURN false; END IF;
 parts:=regexp_split_to_array(regexp_replace(p_expr,'(^[[:blank:]]+)|([[:blank:]]+$)','','g'),'[[:blank:]]+');
 local_ts:=p_ts AT TIME ZONE p_tz;
 dow:=extract(dow FROM local_ts)::integer;
 RETURN mirv_agent.cron_field(parts[1],extract(minute FROM local_ts)::integer,0,59)
  AND mirv_agent.cron_field(parts[2],extract(hour FROM local_ts)::integer,0,23)
  AND mirv_agent.cron_field(parts[3],extract(day FROM local_ts)::integer,1,31)
  AND mirv_agent.cron_field(parts[4],extract(month FROM local_ts)::integer,1,12)
  AND (mirv_agent.cron_field(parts[5],dow,0,7) OR (dow=0 AND mirv_agent.cron_field(parts[5],7,0,7)));
 END
$$;
CREATE FUNCTION mirv_agent.cron_prev(p_expr text,p_ts timestamptz,p_tz text) RETURNS timestamptz
 LANGUAGE plpgsql STABLE SET search_path=pg_catalog AS $$
 DECLARE parts text[]; local_now timestamp; local_day timestamp; day_offset integer;
  cutoff_hour integer; cutoff_minute integer; max_hour integer; max_minute integer;
  candidate_local timestamp; candidate timestamptz; dow integer;
 BEGIN
 IF p_ts IS NULL OR NOT mirv_agent.timezone_valid(p_tz) OR NOT mirv_agent.cron_valid(p_expr) THEN RETURN NULL; END IF;
 local_now:=p_ts AT TIME ZONE p_tz;
 parts:=regexp_split_to_array(regexp_replace(p_expr,'(^[[:blank:]]+)|([[:blank:]]+$)','','g'),'[[:blank:]]+');
 FOR day_offset IN 0..2 LOOP
  local_day:=date_trunc('day',local_now)-make_interval(days=>day_offset);
  IF day_offset=0 THEN
   cutoff_hour:=extract(hour FROM local_now)::integer;
   cutoff_minute:=extract(minute FROM local_now)::integer;
  ELSE
   cutoff_hour:=23; cutoff_minute:=59;
  END IF;
  dow:=extract(dow FROM local_day)::integer;
  IF mirv_agent.cron_field(parts[3],extract(day FROM local_day)::integer,1,31)
   AND mirv_agent.cron_field(parts[4],extract(month FROM local_day)::integer,1,12)
   AND (mirv_agent.cron_field(parts[5],dow,0,7) OR (dow=0 AND mirv_agent.cron_field(parts[5],7,0,7)))
  THEN
   max_hour:=NULL; max_minute:=NULL;
   SELECT max(h) INTO max_hour FROM generate_series(0,cutoff_hour) h WHERE mirv_agent.cron_field(parts[2],h,0,23);
   IF max_hour IS NOT NULL THEN
    IF max_hour=cutoff_hour THEN
     SELECT max(m) INTO max_minute FROM generate_series(0,cutoff_minute) m WHERE mirv_agent.cron_field(parts[1],m,0,59);
     IF max_minute IS NULL AND cutoff_hour>0 THEN
      SELECT max(h) INTO max_hour FROM generate_series(0,cutoff_hour-1) h WHERE mirv_agent.cron_field(parts[2],h,0,23);
      IF max_hour IS NOT NULL THEN
       SELECT max(m) INTO max_minute FROM generate_series(0,59) m WHERE mirv_agent.cron_field(parts[1],m,0,59);
      END IF;
     END IF;
    ELSE
     SELECT max(m) INTO max_minute FROM generate_series(0,59) m WHERE mirv_agent.cron_field(parts[1],m,0,59);
    END IF;
   END IF;
   IF max_hour IS NOT NULL AND max_minute IS NOT NULL THEN
    candidate_local:=local_day+make_interval(hours=>max_hour,mins=>max_minute);
    candidate:=candidate_local AT TIME ZONE p_tz;
    IF candidate<=p_ts THEN RETURN candidate; END IF;
   END IF;
  END IF;
 END LOOP;
 RETURN NULL;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.schedule_validate(),mirv_agent.cron_match(text,timestamptz,text),mirv_agent.cron_prev(text,timestamptz,text) FROM PUBLIC;
CREATE OR REPLACE FUNCTION mirv_agent.scheduler_tick(p_now timestamptz DEFAULT clock_timestamp()) RETURNS integer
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
   SELECT max(c.scheduled_for) INTO last_for FROM mirv_agent.commands c WHERE c.agent_id=ag.id AND c.schedule_id=sid;
   -- Bounded catch-up: materialize only the latest missed occurrence within
   -- 26 hours. This makes a restart recover one run without a command storm.
   candidate:=mirv_agent.cron_prev(sch->>'cron',p_now,sch->>'timezone');
   CONTINUE WHEN candidate IS NULL OR candidate < p_now - interval '26 hours' OR candidate < ag.enrolled_at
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
  END IF;
 END LOOP;
 RETURN created;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.scheduler_tick(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.scheduler_tick(timestamptz) TO mirv_runtime;
CREATE OR REPLACE FUNCTION mirv_agent.enroll(p_key_digest bytea,p_org uuid,p_dept uuid,p_loc uuid,p_hostname text,p_os text,p_arch text,p_agent_version text,p_capabilities jsonb,p_nonce text,p_credential_digest bytea)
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
 -- last_seen_at stays NULL until the first authenticated poll: a newly
 -- enrolled agent is never_seen, not online.
 INSERT INTO mirv_agent.agents(org_id,created_by_key_id,hostname,os,arch,agent_version,capabilities)
 VALUES(target_org,k.id,btrim(p_hostname),btrim(p_os),p_arch,p_agent_version,p_capabilities) RETURNING id INTO aid;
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
REVOKE ALL ON FUNCTION mirv_agent.enroll(bytea,uuid,uuid,uuid,text,text,text,text,jsonb,text,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.enroll(bytea,uuid,uuid,uuid,text,text,text,text,jsonb,text,bytea) TO mirv_runtime;
