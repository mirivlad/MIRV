-- TMS #352: expose latest inventory request outcome, snapshot and linked
-- Inventory asset / discovered observation directly in the agent card API.
CREATE OR REPLACE FUNCTION mirv_agent.agent_list_json(p_agent uuid) RETURNS jsonb
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE result jsonb;
 BEGIN
 SELECT mirv_agent.core_json(a.id)||jsonb_build_object(
  'group',(SELECT jsonb_build_object('id',g.id,'name',g.name) FROM mirv_agent.group_members gm JOIN mirv_agent.groups g ON g.id=gm.group_id WHERE gm.agent_id=a.id),
  'last_inventory_at',coalesce(a.last_inventory_at,(SELECT max(s.received_at) FROM mirv_agent.snapshots s WHERE s.org_id=a.org_id AND s.agent_id=a.id)),
  'next_inventory_at',(SELECT min(r.scheduled_for) FROM mirv_agent.requests r WHERE r.org_id=a.org_id AND r.agent_id=a.id AND r.state='pending' AND r.scheduled_for IS NOT NULL),
  'latest_inventory_state',(SELECT r.state FROM mirv_agent.requests r WHERE r.org_id=a.org_id AND r.agent_id=a.id AND r.kind='inventory' ORDER BY r.created_at DESC,r.id DESC LIMIT 1),
  'latest_inventory_error_code',(SELECT r.error_code FROM mirv_agent.requests r WHERE r.org_id=a.org_id AND r.agent_id=a.id AND r.kind='inventory' ORDER BY r.created_at DESC,r.id DESC LIMIT 1),
  'latest_inventory_request_at',(SELECT r.updated_at FROM mirv_agent.requests r WHERE r.org_id=a.org_id AND r.agent_id=a.id AND r.kind='inventory' ORDER BY r.created_at DESC,r.id DESC LIMIT 1),
  'active_request_count',(SELECT count(*) FROM mirv_agent.requests r WHERE r.org_id=a.org_id AND r.agent_id=a.id AND r.state IN ('pending','running')))
 INTO result
 FROM mirv_agent.agents a WHERE a.id=p_agent;
 RETURN result;
 END
$$;

CREATE FUNCTION mirv_agent.inventory_request_snapshot(p_org uuid,p_agent uuid,p_request uuid) RETURNS jsonb
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE r mirv_agent.requests%ROWTYPE; s mirv_agent.snapshots%ROWTYPE; sample_text text; sample uuid;
  empty jsonb:=jsonb_build_object('result_sample_id',null,'result_linked',false,'snapshot_id',null,
   'snapshot_sample_id',null,'snapshot_received_at',null,'snapshot_collected_at',null);
 BEGIN
 SELECT * INTO r FROM mirv_agent.requests
  WHERE id=p_request AND org_id=p_org AND agent_id=p_agent AND kind='inventory';
 IF NOT FOUND OR r.state<>'succeeded' OR r.result IS NULL OR jsonb_typeof(r.result->'sample_id')<>'string' THEN
  RETURN empty;
 END IF;
 sample_text:=r.result->>'sample_id';
 IF sample_text !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
  RETURN empty;
 END IF;
 sample:=sample_text::uuid;
 SELECT * INTO s FROM mirv_agent.snapshots sn
  WHERE sn.org_id=p_org AND sn.agent_id=p_agent AND sn.sample_id=sample;
 IF NOT FOUND THEN
  -- Unchanged deliveries are deduplicated to a compact receipt pointing at
  -- the already stored snapshot for this exact agent and organization.
  SELECT sn.* INTO s FROM mirv_agent.agent_requests ar
   JOIN mirv_agent.snapshots sn ON sn.org_id=ar.org_id AND sn.agent_id=p_agent
   WHERE ar.org_id=p_org AND ar.actor_type='agent' AND ar.actor_id=p_agent
    AND ar.operation='agent.snapshot' AND ar.request_key=sample_text
    AND ar.result->>'snapshot_id'=sn.id::text
   ORDER BY ar.created_at LIMIT 1;
 END IF;
 IF NOT FOUND THEN
  RETURN jsonb_set(empty,'{result_sample_id}',to_jsonb(sample_text),false);
 END IF;
 RETURN jsonb_build_object('result_sample_id',sample_text,'result_linked',true,
  'snapshot_id',s.id,'snapshot_sample_id',s.sample_id,
  'snapshot_received_at',s.received_at,'snapshot_collected_at',s.collected_at);
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.agent_detail(p_token bytea,p_id uuid)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_agent.agents%ROWTYPE; role_name text; result jsonb;
  snap_id uuid; snap_sample text; latest_inv jsonb; latest_success jsonb; linked jsonb; discovered jsonb;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR p_id IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO a FROM mirv_agent.agents WHERE id=p_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,a.org_id);
 IF role_name IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 SELECT s.id,s.sample_id::text INTO snap_id,snap_sample FROM mirv_agent.snapshots s
  WHERE s.org_id=a.org_id AND s.agent_id=a.id
  ORDER BY s.received_at DESC,s.id DESC LIMIT 1;
 latest_inv:=(SELECT mirv_agent.request_json(r.id)||mirv_agent.inventory_request_snapshot(a.org_id,a.id,r.id)
  FROM mirv_agent.requests r
  WHERE r.org_id=a.org_id AND r.agent_id=a.id AND r.kind='inventory'
  ORDER BY r.created_at DESC,r.id DESC LIMIT 1);
 latest_success:=(SELECT mirv_agent.request_json(r.id)||mirv_agent.inventory_request_snapshot(a.org_id,a.id,r.id)
  FROM mirv_agent.requests r
  WHERE r.org_id=a.org_id AND r.agent_id=a.id AND r.kind='inventory' AND r.state='succeeded'
  ORDER BY r.updated_at DESC,r.created_at DESC,r.id DESC LIMIT 1);
 linked:=(SELECT coalesce(jsonb_agg(x ORDER BY x->>'name'),'[]'::jsonb) FROM (
  SELECT DISTINCT jsonb_build_object('id',asset.id,'name',asset.name) x
  FROM mirv_agent.observations o
  JOIN mirv_agent.observation_assets m ON m.observation_id=o.id AND m.org_id=o.org_id AND m.removed_at IS NULL
  JOIN mirv_inv.assets asset ON asset.id=m.asset_id AND asset.org_id=o.org_id
  WHERE o.org_id=a.org_id AND o.agent_id=a.id AND snap_id IS NOT NULL
   AND o.last_snapshot_id=snap_id LIMIT 50) q);
 discovered:=(SELECT coalesce(jsonb_agg(x ORDER BY (x->>'entity_kind') DESC,x->>'label'),'[]'::jsonb) FROM (
  SELECT jsonb_build_object(
    'id',o.id,'entity_kind',o.entity_kind,'match_state',o.match_state,
    'hostname',coalesce(o.facts->>'hostname',o.facts->>'name',''),
    'component',o.facts->>'component',
    'label',coalesce(nullif(o.facts->>'hostname',''),nullif(o.facts->>'name',''),nullif(o.facts->>'component',''),o.entity_kind)) x
  FROM mirv_agent.observations o
  WHERE o.org_id=a.org_id AND o.agent_id=a.id AND snap_id IS NOT NULL
   AND o.last_snapshot_id=snap_id
   AND o.match_state<>'matched' AND o.manual_action NOT IN ('ignored','unlinked')
  ORDER BY CASE WHEN o.entity_kind='system' THEN 0 ELSE 1 END,o.first_seen_at,o.id LIMIT 50) q);
 result:=mirv_agent.agent_list_json(a.id)||jsonb_build_object('role',role_name,
  'effective_schedule',mirv_agent.effective_schedule(a.id),
  'active_requests',(SELECT coalesce(jsonb_agg(mirv_agent.request_json(r.id) ORDER BY r.created_at,r.id),'[]'::jsonb) FROM mirv_agent.requests r WHERE r.org_id=a.org_id AND r.agent_id=a.id AND r.state IN ('pending','running')),
  'latest_inventory_request',latest_inv,
  'latest_successful_inventory_request',latest_success,
  'latest_inventory_linked_assets',linked,
  'latest_inventory_discovered',discovered,
  'latest_snapshot',(SELECT jsonb_build_object('sample_id',s.sample_id,'snapshot_id',s.id,'collected_at',s.collected_at,'received_at',s.received_at,'summary',s.summary,'content_sha256',encode(s.content_sha256,'hex')) FROM mirv_agent.snapshots s WHERE s.org_id=a.org_id AND s.agent_id=a.id ORDER BY s.collected_at DESC,s.id DESC LIMIT 1),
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
   SELECT jsonb_build_object('kind','request','id',re.id,'request_id',re.request_id,'from_state',re.from_state,'action',re.to_state,'actor_type',re.actor_type,'actor_id',re.actor_id,'details',re.details,'occurred_at',re.occurred_at,
    'request_kind',r.kind,'request_reason',r.reason,'request_state',r.state,'error_code',r.error_code) x
   FROM mirv_agent.request_events re JOIN mirv_agent.requests r ON r.id=re.request_id AND r.org_id=re.org_id
   WHERE re.org_id=a.org_id AND re.agent_id=a.id
   UNION ALL
   SELECT jsonb_build_object('kind','snapshot','id',s.id,'action','snapshot.'||s.source,'details',jsonb_build_object('sample_id',s.sample_id,'source',s.source,'agent_version',s.agent_version),'occurred_at',s.received_at,'sample_id',s.sample_id) x
   FROM mirv_agent.snapshots s WHERE s.org_id=a.org_id AND s.agent_id=a.id
  ) u ORDER BY x->>'occurred_at' DESC LIMIT 100 OFFSET p_offset
 ) q);
 END
$$;

REVOKE ALL ON FUNCTION mirv_agent.inventory_request_snapshot(uuid,uuid,uuid),
 mirv_agent.agent_detail(bytea,uuid),mirv_agent.agent_history(bytea,uuid,integer) FROM PUBLIC,mirv_runtime;
REVOKE ALL ON FUNCTION mirv_agent.agent_list_json(uuid) FROM PUBLIC,mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_agent.agent_detail(bytea,uuid),mirv_agent.agent_history(bytea,uuid,integer) TO mirv_runtime;
