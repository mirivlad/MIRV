-- TMS #229: remove catch-up/backlog. scheduler_tick no longer materializes
-- missed occurrences of interval/time/cron schedules: only a future
-- occurrence of an interval schedule (the next one after the last
-- materialized one) is created. Time and cron kinds no longer materialize
-- missed occurrences. The agent keeps a single actual snapshot locally
-- (agent/internal/snapshot) and persists lastCollection.
CREATE OR REPLACE FUNCTION mirv_agent.scheduler_tick(p_now timestamptz DEFAULT clock_timestamp()) RETURNS integer
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE ag record; sch jsonb; sid uuid; interval_sec integer; jitter integer; last_for timestamptz; candidate timestamptz;
  hash_int bigint; jit integer; created integer:=0; cmd_id uuid;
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
   -- No catch-up: only a future occurrence is materialized.
   IF candidate>p_now THEN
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
  END IF;
 END LOOP;
 RETURN created;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.scheduler_tick(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.scheduler_tick(timestamptz) TO mirv_runtime;
