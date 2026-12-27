-- TMS #224 owner decision: snapshot history contains only material hardware or
-- software configuration changes for the full lifetime of the PC agent record.
-- The first snapshot is stored; unchanged successful inventories only update
-- the agent's last_inventory_at and never create a historical row. Accepted
-- unchanged deliveries are recorded as compact receipts in the existing
-- agent_requests ledger (no payload) so replays stay idempotent and detect
-- same-sample conflicts even after a later changed state. Snapshot retention
-- is removed; unrelated request/rate-limit cleanup is unchanged.
ALTER TABLE mirv_agent.agents ADD COLUMN last_inventory_at timestamptz;
UPDATE mirv_agent.agents a
 SET last_inventory_at=(SELECT max(s.received_at) FROM mirv_agent.snapshots s
  WHERE s.org_id=a.org_id AND s.agent_id=a.id)
 WHERE last_inventory_at IS NULL;
ALTER TABLE mirv_agent.snapshots ADD COLUMN state_sha256 bytea
 CHECK(state_sha256 IS NULL OR octet_length(state_sha256)=32);
-- Existing rows keep a deterministic state hash without re-parsing payloads.
-- Pre-release upgrade databases may therefore store one extra snapshot on the
-- first post-upgrade collection; later comparisons use the normalized hash.
UPDATE mirv_agent.snapshots SET state_sha256=content_sha256 WHERE state_sha256 IS NULL;
CREATE INDEX agent_snapshots_latest ON mirv_agent.snapshots(org_id,agent_id,received_at DESC,id DESC);
ALTER TABLE mirv_agent.agent_requests DROP CONSTRAINT agent_requests_actor_type_check;
ALTER TABLE mirv_agent.agent_requests ADD CONSTRAINT agent_requests_actor_type_check
 CHECK(actor_type IN ('user','mcp','agent'));

DROP FUNCTION IF EXISTS mirv_agent.store_snapshot(uuid,uuid,uuid,text,uuid,timestamptz,text,text,bytea,bytea,integer,integer,jsonb,jsonb);
DROP FUNCTION IF EXISTS mirv_agent.snapshot_store(bytea,uuid,timestamptz,text,text,bytea,bytea,integer,integer,jsonb,jsonb);
DROP FUNCTION IF EXISTS mirv_agent.import_snapshot(bytea,uuid,text,uuid,timestamptz,text,text,bytea,bytea,bytea,integer,integer,jsonb,jsonb);

CREATE FUNCTION mirv_agent.store_snapshot(p_org uuid,p_agent uuid,p_imported uuid,p_source text,p_sample uuid,p_collected timestamptz,p_agent_version text,p_collector_version text,p_content bytea,p_state_sha256 bytea,p_payload bytea,p_payload_bytes integer,p_uncompressed integer,p_summary jsonb,p_observations jsonb)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE existing mirv_agent.snapshots%ROWTYPE; latest mirv_agent.snapshots%ROWTYPE; receipt mirv_agent.agent_requests%ROWTYPE;
  sid uuid; days integer; result jsonb; now_ts timestamptz:=clock_timestamp();
 BEGIN
 IF p_org IS NULL OR p_source IS NULL OR p_source NOT IN ('agent','offline') OR p_sample IS NULL
  OR p_collected IS NULL OR p_agent_version IS NULL OR length(p_agent_version) NOT BETWEEN 1 AND 64
  OR length(coalesce(p_collector_version,''))>64 OR p_content IS NULL OR octet_length(p_content)<>32
  OR p_state_sha256 IS NULL OR octet_length(p_state_sha256)<>32
  OR p_payload IS NULL OR p_payload_bytes IS NULL OR p_payload_bytes NOT BETWEEN 1 AND 8388608 OR octet_length(p_payload)<>p_payload_bytes
  OR p_uncompressed IS NULL OR p_uncompressed NOT BETWEEN 1 AND 4194304
  OR p_summary IS NULL OR jsonb_typeof(p_summary)<>'object' OR p_observations IS NULL OR jsonb_typeof(p_observations)<>'array'
 THEN RAISE EXCEPTION 'invalid snapshot' USING ERRCODE='22023'; END IF;
 IF NOT EXISTS(SELECT 1 FROM mirv.organizations WHERE id=p_org AND archived_at IS NULL) THEN RAISE EXCEPTION 'invalid organization' USING ERRCODE='22023'; END IF;
 IF p_source='agent' AND (p_agent IS NULL OR p_imported IS NOT NULL) THEN RAISE EXCEPTION 'invalid snapshot' USING ERRCODE='22023'; END IF;
 IF p_source='offline' AND (p_agent IS NOT NULL OR p_imported IS NULL) THEN RAISE EXCEPTION 'invalid snapshot' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT * INTO existing FROM mirv_agent.snapshots WHERE org_id=p_org AND sample_id=p_sample FOR UPDATE;
 IF FOUND THEN
  IF existing.content_sha256<>p_content THEN RAISE EXCEPTION 'snapshot conflict' USING ERRCODE='M0034'; END IF;
  RETURN jsonb_build_object('sample_id',p_sample,'status','duplicate','snapshot_id',existing.id,'received_at',existing.received_at,'changed',false);
 END IF;
 IF p_source='agent' THEN
  SELECT * INTO receipt FROM mirv_agent.agent_requests q
   WHERE q.actor_type='agent' AND q.org_id=p_org AND q.operation='agent.snapshot' AND q.request_key=p_sample::text
   ORDER BY q.created_at,q.actor_id LIMIT 1;
  IF FOUND THEN
   IF receipt.fingerprint<>p_content THEN RAISE EXCEPTION 'snapshot conflict' USING ERRCODE='M0034'; END IF;
   RETURN jsonb_build_object('sample_id',p_sample,'status','duplicate','snapshot_id',receipt.result->'snapshot_id',
    'received_at',receipt.result->'received_at','changed',false);
  END IF;
  SELECT * INTO latest FROM mirv_agent.snapshots
   WHERE org_id=p_org AND agent_id=p_agent
   ORDER BY received_at DESC,id DESC LIMIT 1;
  IF FOUND AND latest.state_sha256=p_state_sha256 THEN
   UPDATE mirv_agent.agents SET last_inventory_at=now_ts WHERE org_id=p_org AND id=p_agent;
   INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
   VALUES('agent',p_agent,p_org,'agent.snapshot',p_sample::text,p_content,
    jsonb_build_object('snapshot_id',latest.id,'received_at',now_ts,'collected_at',p_collected,'bytes',p_uncompressed));
   RETURN jsonb_build_object('sample_id',p_sample,'status','accepted','snapshot_id',latest.id,'received_at',now_ts,'changed',false);
  END IF;
 END IF;
 SELECT retention_days INTO days FROM mirv_agent.agent_policies WHERE org_id=p_org;
 days:=coalesce(days,365);
 INSERT INTO mirv_agent.snapshots(org_id,agent_id,source,sample_id,content_sha256,state_sha256,payload,payload_bytes,uncompressed_bytes,collected_at,agent_version,collector_version,warnings,errors,summary,imported_by,retention_until)
 VALUES(p_org,p_agent,p_source,p_sample,p_content,p_state_sha256,p_payload,p_payload_bytes,p_uncompressed,p_collected,p_agent_version,coalesce(p_collector_version,''),
  coalesce(p_summary->'warnings','[]'::jsonb),coalesce(p_summary->'errors','[]'::jsonb),p_summary,p_imported,clock_timestamp()+make_interval(days=>days))
 RETURNING id INTO sid;
 IF p_agent IS NOT NULL THEN
  UPDATE mirv_agent.agents SET last_inventory_at=clock_timestamp() WHERE org_id=p_org AND id=p_agent;
 END IF;
 PERFORM mirv_agent.process_observations(p_org,p_agent,sid,p_observations);
 result:=jsonb_build_object('sample_id',p_sample,'status','accepted','snapshot_id',sid,'received_at',clock_timestamp(),'changed',true);
 PERFORM mirv_agent.record_event(p_org,p_agent,CASE WHEN p_source='agent' THEN 'agent' ELSE 'user' END,coalesce(p_agent,p_imported),'snapshot.received','agent_snapshot',sid,
  jsonb_build_object('sample_id',p_sample,'bytes',p_uncompressed,'sha256',encode(p_content,'hex'),'observations',jsonb_array_length(p_observations)));
 RETURN result;
 END
$$;

CREATE FUNCTION mirv_agent.snapshot_store(p_digest bytea,p_sample uuid,p_collected timestamptz,p_agent_version text,p_collector_version text,p_content bytea,p_state_sha256 bytea,p_payload bytea,p_payload_bytes integer,p_uncompressed integer,p_summary jsonb,p_observations jsonb)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE a record; result jsonb;
 BEGIN
 SELECT * INTO a FROM mirv_agent.agent_auth(p_digest);
 IF NOT FOUND THEN RAISE EXCEPTION 'invalid credential' USING ERRCODE='M0031'; END IF;
 IF a.org_archived THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 PERFORM mirv_agent.agent_touch(p_digest);
 result:=mirv_agent.store_snapshot(a.org_id,a.agent_id,NULL,'agent',p_sample,p_collected,p_agent_version,p_collector_version,p_content,p_state_sha256,p_payload,p_payload_bytes,p_uncompressed,p_summary,p_observations);
 IF result->>'status'='duplicate' THEN
  PERFORM mirv_agent.record_event(a.org_id,a.agent_id,'agent',a.agent_id,'snapshot.duplicate','agent_snapshot',(result->>'snapshot_id')::uuid,jsonb_build_object('sample_id',p_sample));
  PERFORM mirv_agent.record_audit(a.org_id,'agent',a.agent_id,'snapshot.duplicate','agent_snapshot',(result->>'snapshot_id')::uuid,jsonb_build_object('sample_id',p_sample));
 ELSIF result->>'status'='accepted' AND coalesce((result->>'changed')::boolean,true) THEN
  PERFORM mirv_agent.record_audit(a.org_id,'agent',a.agent_id,'snapshot.accepted','agent_snapshot',(result->>'snapshot_id')::uuid,jsonb_build_object('sample_id',p_sample));
 END IF;
 RETURN result;
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.snapshot_receipt(p_digest bytea,p_sample uuid) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE a record; s mirv_agent.snapshots%ROWTYPE; q mirv_agent.agent_requests%ROWTYPE;
 BEGIN
 SELECT * INTO a FROM mirv_agent.agent_auth(p_digest);
 IF NOT FOUND THEN RAISE EXCEPTION 'invalid credential' USING ERRCODE='M0031'; END IF;
 IF a.org_archived THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 SELECT * INTO s FROM mirv_agent.snapshots WHERE org_id=a.org_id AND agent_id=a.agent_id AND sample_id=p_sample;
 IF FOUND THEN
  PERFORM mirv_agent.agent_touch(p_digest);
  RETURN jsonb_build_object('sample_id',s.sample_id,'status','accepted','snapshot_id',s.id,'received_at',s.received_at,
   'collected_at',s.collected_at,'content_sha256',encode(s.content_sha256,'hex'),'bytes',s.uncompressed_bytes);
 END IF;
 SELECT * INTO q FROM mirv_agent.agent_requests r
  WHERE r.actor_type='agent' AND r.actor_id=a.agent_id AND r.org_id=a.org_id
   AND r.operation='agent.snapshot' AND r.request_key=p_sample::text;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 PERFORM mirv_agent.agent_touch(p_digest);
 RETURN jsonb_build_object('sample_id',p_sample,'status','accepted','snapshot_id',q.result->'snapshot_id',
  'received_at',q.result->'received_at','collected_at',q.result->'collected_at',
  'content_sha256',encode(q.fingerprint,'hex'),'bytes',q.result->'bytes');
 END
$$;
CREATE FUNCTION mirv_agent.import_snapshot(p_token bytea,p_org uuid,p_key text,p_sample uuid,p_collected timestamptz,p_agent_version text,p_collector_version text,p_content bytea,p_state_sha256 bytea,p_expected bytea,p_payload bytea,p_payload_bytes integer,p_uncompressed integer,p_summary jsonb,p_observations jsonb)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; role_name text; archived timestamptz; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; sid uuid; obs record; serial text; hostname text; fields jsonb; created jsonb; asset uuid; auto_create boolean; idx integer:=0;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NULL OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' OR p_sample IS NULL OR p_content IS NULL OR octet_length(p_content)<>32
  OR p_state_sha256 IS NULL OR octet_length(p_state_sha256)<>32
  OR (p_expected IS NOT NULL AND (octet_length(p_expected)<>32 OR p_expected<>p_content))
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 role_name:=mirv_dir.org_role(actor,p_org);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT archived_at INTO archived FROM mirv.organizations WHERE id=p_org;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF archived IS NOT NULL THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.import',p_org,p_sample,encode(p_content,'hex'),p_uncompressed)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.import' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result||jsonb_build_object('replayed',true);
 END IF;
 result:=mirv_agent.store_snapshot(p_org,NULL,actor,'offline',p_sample,p_collected,p_agent_version,p_collector_version,p_content,p_state_sha256,p_payload,p_payload_bytes,p_uncompressed,p_summary,p_observations);
 sid:=(result->>'snapshot_id')::uuid;
 IF result->>'status'='accepted' THEN
  SELECT coalesce(auto_create_unrecorded,false) INTO auto_create FROM mirv_agent.agent_policies WHERE org_id=p_org;
  IF coalesce(auto_create,false) THEN
   FOR obs IN SELECT o.id,o.facts,i.value_normalized AS serial
    FROM mirv_agent.observations o
    JOIN mirv_agent.observation_identifiers i ON i.observation_id=o.id AND i.org_id=o.org_id AND i.strength='strong' AND i.kind='serial'
    WHERE o.org_id=p_org AND o.snapshot_id=sid AND o.entity_kind='system' AND o.match_state='unmatched'
    ORDER BY o.id LIMIT 500
   LOOP
    idx:=idx+1;
    hostname:=coalesce(obs.facts->>'hostname',obs.facts->>'name','Observed device');
    fields:=jsonb_build_object('name',left(hostname,255),'kind','server','serial_number',left(coalesce(obs.serial,''),128),'accounting','unrecorded','notes','Created from offline agent import');
    created:=mirv_inv.write(p_token,p_org,NULL,'create',0,left(p_key,110)||'-auto'||idx::text,fields);
    asset:=nullif(created->>'id','')::uuid;
    IF asset IS NOT NULL THEN
     INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence,created_by)
     VALUES(p_org,obs.id,asset,'auto_strong',jsonb_build_object('reason','policy_auto_create','imported',true),actor);
     UPDATE mirv_agent.observations SET match_state='matched',version=version+1 WHERE id=obs.id;
     UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp() WHERE org_id=p_org AND observation_id=obs.id AND status='suggested';
    END IF;
   END LOOP;
  END IF;
  PERFORM mirv_agent.record_audit(p_org,'user',actor,'agent.import','agent_snapshot',sid,
   jsonb_build_object('sample_id',p_sample,'sha256',encode(p_content,'hex'),'bytes',p_uncompressed));
 ELSIF result->>'status'='duplicate' THEN
  PERFORM mirv_agent.record_audit(p_org,'user',actor,'agent.import.duplicate','agent_snapshot',sid,
   jsonb_build_object('sample_id',p_sample,'sha256',encode(p_content,'hex')));
 END IF;
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,p_org,'agent.import',p_key,fp,result);
 RETURN result||jsonb_build_object('replayed',false);
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.agent_list_json(p_agent uuid) RETURNS jsonb
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE result jsonb;
 BEGIN
 SELECT mirv_agent.core_json(a.id)||jsonb_build_object(
  'group',(SELECT jsonb_build_object('id',g.id,'name',g.name) FROM mirv_agent.group_members gm JOIN mirv_agent.groups g ON g.id=gm.group_id WHERE gm.agent_id=a.id),
  'last_inventory_at',coalesce(a.last_inventory_at,(SELECT max(s.received_at) FROM mirv_agent.snapshots s WHERE s.org_id=a.org_id AND s.agent_id=a.id)),
  'next_inventory_at',(SELECT min(r.scheduled_for) FROM mirv_agent.requests r WHERE r.org_id=a.org_id AND r.agent_id=a.id AND r.state='pending' AND r.scheduled_for IS NOT NULL),
  'active_request_count',(SELECT count(*) FROM mirv_agent.requests r WHERE r.org_id=a.org_id AND r.agent_id=a.id AND r.state IN ('pending','running')))
 INTO result
 FROM mirv_agent.agents a WHERE a.id=p_agent;
 RETURN result;
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.retention_cleanup(p_now timestamptz DEFAULT clock_timestamp()) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE requests_deleted integer:=0;
 BEGIN
 IF p_now IS NULL THEN RAISE EXCEPTION 'invalid time' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420114);
 -- Snapshot history is permanent for the lifetime of the agent record; the
 -- former time-based snapshot deletion is intentionally removed. Unrelated
 -- request/rate-limit cleanup stays unchanged.
 DELETE FROM mirv_agent.agent_rate_limits WHERE window_start < p_now - interval '2 days';
 WITH gone AS (DELETE FROM mirv_agent.agent_requests q
  WHERE q.created_at < p_now - interval '30 days'
   AND NOT (q.actor_type='agent' AND q.operation='agent.snapshot')
  RETURNING 1)
  SELECT count(*) INTO requests_deleted FROM gone;
 RETURN jsonb_build_object('snapshots_deleted',0,'observations_deleted',0,'requests_deleted',requests_deleted);
 END
$$;

REVOKE ALL ON FUNCTION mirv_agent.store_snapshot(uuid,uuid,uuid,text,uuid,timestamptz,text,text,bytea,bytea,bytea,integer,integer,jsonb,jsonb),mirv_agent.snapshot_store(bytea,uuid,timestamptz,text,text,bytea,bytea,bytea,integer,integer,jsonb,jsonb),mirv_agent.snapshot_receipt(bytea,uuid),mirv_agent.import_snapshot(bytea,uuid,text,uuid,timestamptz,text,text,bytea,bytea,bytea,bytea,integer,integer,jsonb,jsonb),mirv_agent.retention_cleanup(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.snapshot_store(bytea,uuid,timestamptz,text,text,bytea,bytea,bytea,integer,integer,jsonb,jsonb),mirv_agent.snapshot_receipt(bytea,uuid),mirv_agent.import_snapshot(bytea,uuid,text,uuid,timestamptz,text,text,bytea,bytea,bytea,bytea,integer,integer,jsonb,jsonb),mirv_agent.retention_cleanup(timestamptz) TO mirv_runtime;
