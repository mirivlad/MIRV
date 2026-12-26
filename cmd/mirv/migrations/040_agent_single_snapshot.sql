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
CREATE FUNCTION mirv_agent.schedule_jitter(p_agent uuid,p_schedule uuid,p_scope_type text,p_scope_id uuid,p_candidate timestamptz,p_jitter_seconds integer) RETURNS integer
 LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog AS $$
 DECLARE key text; digest bytea; value bigint;
 BEGIN
 IF p_candidate IS NULL OR p_jitter_seconds IS NULL OR p_jitter_seconds<=0 THEN RETURN 0; END IF;
 key:=lower(coalesce(p_agent::text,'')||'|'||coalesce(p_schedule::text,'')||'|'||
  coalesce(p_scope_type,'')||'|'||coalesce(p_scope_id::text,'')||'|'||
  to_char(p_candidate AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'));
 digest:=decode(md5(key),'hex');
 value:=get_byte(digest,0)::bigint*16777216+get_byte(digest,1)::bigint*65536+
  get_byte(digest,2)::bigint*256+get_byte(digest,3)::bigint;
 RETURN (value%(p_jitter_seconds::bigint+1))::integer;
 END
$$;
CREATE FUNCTION mirv_agent.cron_next(p_expr text,p_start timestamptz,p_tz text) RETURNS timestamptz
 LANGUAGE plpgsql STABLE SET search_path=pg_catalog AS $$
 DECLARE parts text[]; local_start timestamp; local_day timestamp; day_offset integer;
  offsets integer[]; h integer; m integer; local_candidate timestamp; candidate timestamptz; best timestamptz;
 BEGIN
 IF p_start IS NULL OR NOT mirv_agent.timezone_valid(p_tz) OR NOT mirv_agent.cron_valid(p_expr) THEN RETURN NULL; END IF;
 local_start:=p_start AT TIME ZONE p_tz;
 parts:=regexp_split_to_array(regexp_replace(p_expr,'(^[[:blank:]]+)|([[:blank:]]+$)','','g'),'[[:blank:]]+');
 -- Ten years cover annual and leap-day expressions, including the skipped
 -- 2100 century leap year between 2096 and 2104.
 FOR day_offset IN 0..3660 LOOP
  local_day:=date_trunc('day',local_start)+make_interval(days=>day_offset);
  CONTINUE WHEN NOT mirv_agent.cron_date_matches(parts,local_day);
  offsets:=mirv_agent.cron_offsets(local_day,p_tz);
  best:=NULL;
  FOR h IN 0..23 LOOP
   CONTINUE WHEN NOT mirv_agent.cron_field(parts[2],h,0,23);
   FOR m IN 0..59 LOOP
    CONTINUE WHEN NOT mirv_agent.cron_field(parts[1],m,0,59);
    local_candidate:=local_day+make_interval(hours=>h,mins=>m);
    FOREACH candidate IN ARRAY mirv_agent.cron_resolve_local(local_candidate,p_tz,offsets) LOOP
     IF candidate>p_start AND (best IS NULL OR candidate<best) THEN best:=candidate; END IF;
    END LOOP;
   END LOOP;
  END LOOP;
  IF best IS NOT NULL THEN RETURN best; END IF;
 END LOOP;
 RETURN NULL;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.schedule_jitter(uuid,uuid,text,uuid,timestamptz,integer),mirv_agent.cron_next(text,timestamptz,text) FROM PUBLIC;
-- TMS #230: set-based scheduler tick. The previous PL/pgSQL loop performed a
-- per-agent EXISTS lookup over commands, causing O(agents*commands) work and
-- making a large fleet exceed the worker timeout and roll back every tick.
-- The partial index and lateral lookups keep per-schedule checks index-backed,
-- while inserts/events are materialized in one statement under the advisory lock.
CREATE INDEX IF NOT EXISTS agent_commands_active_schedule
 ON mirv_agent.commands(agent_id)
 WHERE kind='inventory' AND reason='schedule'
  AND state IN ('queued','delivered','accepted','running');
CREATE OR REPLACE FUNCTION mirv_agent.scheduler_tick(p_now timestamptz DEFAULT clock_timestamp()) RETURNS integer
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE created integer:=0;
 BEGIN
 IF p_now IS NULL THEN RAISE EXCEPTION 'invalid time' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420112);
 -- Expire commands whose server deadline passed; canceled commands never start.
 UPDATE mirv_agent.commands SET state='expired',version=version+1,updated_at=clock_timestamp()
 WHERE state IN ('queued','delivered','accepted','running') AND expires_at IS NOT NULL AND expires_at<=p_now;
 -- Effective schedule changes cancel only queued scheduled commands from the
 -- outdated rule (safe to cancel) with audit events. Delivered/accepted/running
 -- commands are never canceled here; they keep blocking new scheduled commands
 -- below until they reach a terminal state. Manual commands have reason
 -- 'manual' and are never touched.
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
  FROM mirv_agent.commands c
  JOIN mirv_agent.agents a ON a.id=c.agent_id
  JOIN mirv.organizations o ON o.id=c.org_id
  LEFT JOIN selected r ON r.agent_id=c.agent_id
  WHERE c.state='queued' AND c.kind='inventory' AND c.reason='schedule'
   AND a.archived_at IS NULL AND a.revoked_at IS NULL AND o.archived_at IS NULL
   AND (r.schedule_id IS DISTINCT FROM c.schedule_id
        OR NOT coalesce(r.enabled,false)
        OR (r.schedule_id=c.schedule_id AND c.schedule_id IS NOT NULL
            AND c.created_at < r.schedule_updated_at))
 ),
 canceled AS (
  UPDATE mirv_agent.commands c SET state='canceled',version=c.version+1,updated_at=clock_timestamp()
  FROM stale s WHERE c.id=s.id AND c.state='queued'
  RETURNING c.id,c.org_id,c.agent_id
 )
 INSERT INTO mirv_agent.command_events(org_id,agent_id,command_id,from_state,to_state,actor_type,details)
 SELECT org_id,agent_id,id,'queued','canceled','system',jsonb_build_object('reason','schedule_changed')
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
   coalesce(lf.last_for,e.enrolled_at)+make_interval(secs=>coalesce(e.interval_seconds,0)) AS base,
   GREATEST(p_now,e.enrolled_at) AS threshold,
   GREATEST(p_now,e.enrolled_at-interval '1 microsecond') AS cron_start
  FROM effective e
  LEFT JOIN LATERAL (
   SELECT max(c.scheduled_for) AS last_for
   FROM mirv_agent.commands c
   WHERE c.agent_id=e.agent_id AND c.schedule_id=e.schedule_id
    AND c.scheduled_for IS NOT NULL
    AND c.created_at>=e.schedule_updated_at
  ) lf ON true
  -- Coalesce scheduled commands: never create another scheduled inventory
  -- command while any scheduled one for this agent is active (queued,
  -- delivered, accepted or running), including a command from the previous
  -- effective rule that cannot be safely canceled. Manual and executing
  -- commands are neither canceled nor coalesced into this rule. Expired and
  -- canceled commands were excluded above.
  WHERE e.agent_id NOT IN (
   SELECT c.agent_id FROM mirv_agent.commands c
   WHERE c.kind='inventory' AND c.reason='schedule'
    AND c.state IN ('queued','delivered','accepted','running'))
   -- A future occurrence is already pending: never pile up future commands
   -- on repeated ticks. Once p_now reaches it, the next future one may be
   -- materialized while missed older occurrences remain skipped.
   AND (lf.last_for IS NULL OR lf.last_for<=p_now)
 ),
 time_cache AS MATERIALIZED (
  -- Every fleet-wide time rule resolves its next local occurrence once per
  -- distinct (timezone, time-of-day, threshold) instead of once per agent.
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
    WHEN 'interval' THEN CASE WHEN coalesce(d.interval_seconds,0)<1 THEN NULL ELSE
     d.base+make_interval(secs=>(CASE WHEN d.base<=p_now THEN
      (floor(extract(epoch FROM (p_now-d.base)))::bigint/d.interval_seconds+1)*d.interval_seconds
      ELSE 0 END)::double precision) END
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
  INSERT INTO mirv_agent.commands(org_id,agent_id,kind,reason,payload,schedule_id,scheduled_for,expires_at,deliver_after)
  SELECT s.org_id,s.agent_id,'inventory','schedule','{}'::jsonb,s.schedule_id,s.candidate,
   s.candidate+make_interval(secs=>s.jit)+interval '2 hours',
   s.candidate+make_interval(secs=>s.jit)
  FROM scheduled s
  ORDER BY s.agent_id,s.schedule_id
  ON CONFLICT(agent_id,schedule_id,scheduled_for) WHERE schedule_id IS NOT NULL AND scheduled_for IS NOT NULL DO NOTHING
  RETURNING id,org_id,agent_id,schedule_id,scheduled_for
 )
 INSERT INTO mirv_agent.command_events(org_id,agent_id,command_id,from_state,to_state,actor_type,details)
 SELECT org_id,agent_id,id,NULL,'queued','system',jsonb_build_object('schedule_id',schedule_id,'scheduled_for',scheduled_for)
 FROM inserted;
 GET DIAGNOSTICS created=ROW_COUNT;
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
