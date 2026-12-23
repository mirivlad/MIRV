-- TMS #230: allow an agent that still owns an active command lease to renew
-- it through the existing accepted/running status transition. This supports
-- post-restart terminal result delivery after the original five-minute lease
-- elapsed without adding a new wire status or relaxing command_result checks.
CREATE FUNCTION mirv_agent.command_lease_check_renewal(p_org uuid,p_agent uuid,p_id uuid,p_lease text)
 RETURNS mirv_agent.commands LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE c mirv_agent.commands%ROWTYPE; d bytea;
 BEGIN
 IF p_id IS NULL OR p_lease IS NULL OR length(p_lease) NOT BETWEEN 1 AND 256 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO c FROM mirv_agent.commands WHERE id=p_id AND org_id=p_org AND agent_id=p_agent FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 d:=sha256(convert_to(p_lease,'UTF8'));
 IF c.lease_token_digest IS NULL OR c.lease_token_digest<>d THEN RAISE EXCEPTION 'stale lease' USING ERRCODE='M0015'; END IF;
 IF c.state IN ('canceled','expired','superseded') OR c.cancel_requested OR (c.state NOT IN ('succeeded','failed') AND c.expires_at<=clock_timestamp()) THEN RAISE EXCEPTION 'command unavailable' USING ERRCODE='M0015'; END IF;
 -- Only an already-accepted/running command may renew an elapsed lease;
 -- delivered/queued commands still require the original lease window (or a
 -- fresh delivery) before acknowledgement.
 IF c.lease_expires_at IS NOT NULL AND c.lease_expires_at<=clock_timestamp()
  AND c.state NOT IN ('succeeded','failed','accepted','running') THEN
  RAISE EXCEPTION 'stale lease' USING ERRCODE='M0015';
 END IF;
 RETURN c;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.command_lease_check_renewal(uuid,uuid,uuid,text) FROM PUBLIC;
CREATE OR REPLACE FUNCTION mirv_agent.command_status(p_digest bytea,p_id uuid,p_lease text,p_state text,p_progress jsonb)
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
 c:=mirv_agent.command_lease_check_renewal(ar.org_id,ar.agent_id,p_id,p_lease);
 IF c.state IN ('queued','delivered') THEN RAISE EXCEPTION 'ack required' USING ERRCODE='M0014'; END IF;
 IF c.state IN ('succeeded','failed') THEN
  IF c.state=p_state THEN RETURN jsonb_build_object('command_id',c.id,'state',c.state,'replayed',true); END IF;
  RAISE EXCEPTION 'invalid transition' USING ERRCODE='M0014'; END IF;
 IF c.state='accepted' AND p_state='running' OR c.state='running' AND p_state='running' OR c.state='accepted' AND p_state='accepted' THEN NULL;
 ELSIF c.state IN ('accepted','running') AND p_state IN ('succeeded','failed','canceled') THEN NULL;
 ELSE RAISE EXCEPTION 'invalid transition' USING ERRCODE='M0014'; END IF;
 UPDATE mirv_agent.commands SET state=p_state,
  lease_expires_at=CASE WHEN p_state IN ('accepted','running') THEN now_ts+interval '5 minutes' ELSE lease_expires_at END,
  version=version+1,updated_at=now_ts WHERE id=c.id;
 INSERT INTO mirv_agent.command_events(org_id,agent_id,command_id,from_state,to_state,actor_type,actor_id,details)
 VALUES(ar.org_id,ar.agent_id,c.id,c.state,p_state,'agent',ar.agent_id,jsonb_build_object('progress',coalesce(p_progress,'{}'::jsonb)));
 PERFORM mirv_agent.record_event(ar.org_id,ar.agent_id,'agent',ar.agent_id,'command.'||p_state,'agent_command',c.id,jsonb_build_object('kind',c.kind));
 IF p_state IN ('succeeded','failed','canceled') THEN
  PERFORM mirv_agent.record_audit(ar.org_id,'agent',ar.agent_id,'command.'||p_state,'agent_command',c.id,jsonb_build_object('kind',c.kind));
 END IF;
 RETURN jsonb_build_object('command_id',c.id,'state',p_state,'replayed',false);
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.command_status(bytea,uuid,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.command_status(bytea,uuid,text,text,jsonb) TO mirv_runtime;
