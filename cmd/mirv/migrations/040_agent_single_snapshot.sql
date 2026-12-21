-- TMS #229: single actual snapshot contract and no-catch-up scheduling.
-- Removes the removed queue_bytes limit from the server config response.
-- Restores interval, time and cron scheduling without catch-up and with
-- coalescing: a tick materializes only the next future occurrence (strictly
-- after p_now) when no scheduled command for that rule is active (queued,
-- delivered, accepted or running). Missed occurrences are skipped without
-- stopping future ones, and active/manual/executing commands are never
-- canceled. Command expiry is relative to delivery (deliver_after + 2 hours),
-- not to the tick time. Deduplication by (agent_id, schedule_id,
-- scheduled_for), jitter, events and disabled rules are preserved.
CREATE FUNCTION mirv_agent.cron_next(p_expr text,p_start timestamptz,p_tz text) RETURNS timestamptz
 LANGUAGE plpgsql STABLE SET search_path=pg_catalog AS $$
 DECLARE parts text[]; local_start timestamp; local_day timestamp; day_offset integer;
  dow integer; candidate_local timestamp; candidate timestamptz;
 BEGIN
 IF p_start IS NULL OR NOT mirv_agent.timezone_valid(p_tz) OR NOT mirv_agent.cron_valid(p_expr) THEN RETURN NULL; END IF;
 local_start:=p_start AT TIME ZONE p_tz;
 parts:=regexp_split_to_array(regexp_replace(p_expr,'(^[[:blank:]]+)|([[:blank:]]+$)','','g'),'[[:blank:]]+');
 -- Search up to ten years to cover annual and leap-day expressions
 -- including skipped century leap years.
 FOR day_offset IN 0..3660 LOOP
  local_day:=date_trunc('day',local_start)+make_interval(days=>day_offset);
  dow:=extract(dow FROM local_day)::integer;
  IF NOT (mirv_agent.cron_field(parts[3],extract(day FROM local_day)::integer,1,31)
   AND mirv_agent.cron_field(parts[4],extract(month FROM local_day)::integer,1,12)
   AND (mirv_agent.cron_field(parts[5],dow,0,7) OR (dow=0 AND mirv_agent.cron_field(parts[5],7,0,7)))) THEN CONTINUE; END IF;
  SELECT min(local_day+make_interval(mins=>m))
   INTO candidate_local
   FROM generate_series(0,1439) m
   WHERE mirv_agent.cron_field(parts[2],m/60,0,23)
    AND mirv_agent.cron_field(parts[1],m%60,0,59)
    AND ((local_day+make_interval(mins=>m)) AT TIME ZONE p_tz)>p_start;
  CONTINUE WHEN candidate_local IS NULL;
  candidate:=candidate_local AT TIME ZONE p_tz;
  IF candidate>p_start THEN RETURN candidate; END IF;
 END LOOP;
 RETURN NULL;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.cron_next(text,timestamptz,text) FROM PUBLIC;
CREATE OR REPLACE FUNCTION mirv_agent.scheduler_tick(p_now timestamptz DEFAULT clock_timestamp()) RETURNS integer
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE ag record; sch jsonb; sid uuid; interval_sec integer; jitter integer; last_for timestamptz;
  candidate timestamptz; deliver_at timestamptz; local_now timestamp; local_day timestamp; threshold timestamptz;
  hash_int bigint; jit integer; created integer:=0; cmd_id uuid; delta_sec bigint; steps bigint;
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
  SELECT max(c.scheduled_for) INTO last_for FROM mirv_agent.commands c WHERE c.agent_id=ag.id AND c.schedule_id=sid;
  -- Coalesce scheduled commands: one active scheduled inventory (queued,
  -- delivered, accepted or running) is the single pending occurrence for
  -- this schedule. Do not create another one while it is active, even if its
  -- scheduled_for is already in the past but it has not expired yet. This
  -- prevents backlog for offline agents and short intervals without
  -- canceling manual or already executing commands. Expired commands are
  -- excluded by the expiry update above.
  CONTINUE WHEN EXISTS (
   SELECT 1 FROM mirv_agent.commands c
   WHERE c.agent_id=ag.id AND c.schedule_id=sid
    AND c.state IN ('queued','delivered','accepted','running'));
  -- A future occurrence is already pending: never pile up future commands
  -- on repeated ticks. Once p_now reaches it, the next future one may be
  -- materialized while missed older occurrences remain skipped.
  CONTINUE WHEN last_for IS NOT NULL AND last_for>p_now;
  candidate:=NULL;
  IF sch->>'kind'='interval' THEN
   interval_sec:=coalesce((sch->>'interval_seconds')::integer,0);
   CONTINUE WHEN interval_sec<1;
   candidate:=coalesce(last_for,ag.enrolled_at)+make_interval(secs=>interval_sec);
   -- Skip all missed old occurrences and land on the first one after p_now.
   IF candidate<=p_now THEN
    delta_sec:=floor(extract(epoch FROM (p_now-candidate)))::bigint;
    steps:=delta_sec/interval_sec+1;
    candidate:=candidate+make_interval(secs=>(steps*interval_sec)::double precision);
   END IF;
  ELSIF sch->>'kind'='time' THEN
   threshold:=GREATEST(p_now,ag.enrolled_at);
   local_now:=threshold AT TIME ZONE (sch->>'timezone');
   local_day:=date_trunc('day',local_now)+coalesce((sch->>'time_of_day')::time,time '03:00');
   candidate:=local_day AT TIME ZONE (sch->>'timezone');
   WHILE candidate<=p_now OR candidate<ag.enrolled_at LOOP
    local_day:=local_day+interval '1 day';
    candidate:=local_day AT TIME ZONE (sch->>'timezone');
   END LOOP;
  ELSIF sch->>'kind'='cron' THEN
   candidate:=mirv_agent.cron_next(sch->>'cron',GREATEST(p_now,ag.enrolled_at-interval '1 microsecond'),sch->>'timezone');
  END IF;
  CONTINUE WHEN candidate IS NULL;
  hash_int:=abs(('x'||substr(md5(ag.id::text||sid::text||candidate::text),1,8))::bit(32)::int)::bigint;
  jit:=CASE WHEN jitter>0 THEN hash_int%(jitter+1) ELSE 0 END;
  deliver_at:=candidate+make_interval(secs=>jit);
  INSERT INTO mirv_agent.commands(org_id,agent_id,kind,reason,payload,schedule_id,scheduled_for,expires_at,deliver_after)
  VALUES(ag.org_id,ag.id,'inventory','schedule','{}'::jsonb,sid,candidate,deliver_at+interval '2 hours',deliver_at)
  ON CONFLICT(agent_id,schedule_id,scheduled_for) WHERE schedule_id IS NOT NULL AND scheduled_for IS NOT NULL DO NOTHING RETURNING id INTO cmd_id;
  IF cmd_id IS NOT NULL THEN
   INSERT INTO mirv_agent.command_events(org_id,agent_id,command_id,from_state,to_state,actor_type,details)
   VALUES(ag.org_id,ag.id,cmd_id,NULL,'queued','system',jsonb_build_object('schedule_id',sid,'scheduled_for',candidate));
   created:=created+1;
  END IF;
 END LOOP;
 RETURN created;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.scheduler_tick(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.scheduler_tick(timestamptz) TO mirv_runtime;
CREATE OR REPLACE FUNCTION mirv_agent.agent_config(p_digest bytea,p_since integer)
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
  'limits',jsonb_build_object('poll_seconds',60,'snapshot_bytes',4194304,'result_bytes',65536));
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.agent_config(bytea,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.agent_config(bytea,integer) TO mirv_runtime;
