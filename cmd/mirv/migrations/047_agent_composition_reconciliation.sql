-- TMS #222 owner clarification 26.12: reconcile observed composition with
-- accounting through persisted proposals of existing Inventory operations.
-- Suggestions never modify Inventory until explicit confirmation; confirmation
-- calls the existing lifecycle/stock transactions and rechecks current basis.
CREATE TABLE mirv_agent.inventory_suggestions (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid NOT NULL REFERENCES mirv.organizations(id),
 system_observation_id uuid NOT NULL REFERENCES mirv_agent.observations(id) ON DELETE CASCADE,
 component_observation_id uuid REFERENCES mirv_agent.observations(id) ON DELETE SET NULL,
 operation text NOT NULL CHECK(operation IN ('install_asset','move_component','accept_component','remove_component')),
 asset_id uuid REFERENCES mirv_inv.assets(id) ON DELETE SET NULL,
 source_host_id uuid REFERENCES mirv_inv.assets(id) ON DELETE SET NULL,
 target_host_id uuid REFERENCES mirv_inv.assets(id) ON DELETE SET NULL,
 reason_key text NOT NULL CHECK(length(reason_key) BETWEEN 1 AND 512),
 status text NOT NULL DEFAULT 'suggested' CHECK(status IN ('suggested','confirmed','rejected','stale')),
 details jsonb NOT NULL DEFAULT '{}'::jsonb CHECK(jsonb_typeof(details)='object'),
 version integer NOT NULL DEFAULT 1 CHECK(version>0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 resolved_by uuid REFERENCES mirv.users(id),
 resolved_at timestamptz,
 UNIQUE(org_id,id)
);
CREATE INDEX agent_inventory_suggestions_list ON mirv_agent.inventory_suggestions(org_id,status,created_at DESC,id DESC);
CREATE INDEX agent_inventory_suggestions_system ON mirv_agent.inventory_suggestions(org_id,system_observation_id,status);
CREATE INDEX agent_inventory_suggestions_observation ON mirv_agent.inventory_suggestions(org_id,component_observation_id,status);
CREATE INDEX agent_inventory_suggestions_asset ON mirv_agent.inventory_suggestions(org_id,asset_id,status);
ALTER TABLE mirv_agent.inventory_suggestions ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.inventory_suggestions FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_inventory_suggestions_deny ON mirv_agent.inventory_suggestions USING(false) WITH CHECK(false);
REVOKE ALL ON TABLE mirv_agent.inventory_suggestions FROM PUBLIC,mirv_runtime;

CREATE FUNCTION mirv_agent.inventory_suggestion_details(p_obs uuid,p_asset uuid,p_source uuid,p_target uuid,p_reason text)
 RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT jsonb_build_object(
  'reason',p_reason,
  'component',o.facts->>'component','observed_model',o.facts->>'model','observed_name',o.facts->>'name',
  'observed_serial',o.facts->>'serial_number','observed_part_number',o.facts->>'part_number',
  'facts_hash',md5(o.facts::text),
  'identifier_signature',(SELECT coalesce(string_agg(i.kind||':'||i.value_normalized,',' ORDER BY i.kind,i.value_normalized),'')
   FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id),
  'asset_name',a.name,'asset_serial',a.serial_number,'asset_inventory_number',a.inventory_number,
  'source_host_name',s.name,'target_host_name',t.name)
 FROM mirv_agent.observations o
 LEFT JOIN mirv_inv.assets a ON a.id=p_asset AND a.org_id=o.org_id
 LEFT JOIN mirv_inv.assets s ON s.id=p_source AND s.org_id=o.org_id
 LEFT JOIN mirv_inv.assets t ON t.id=p_target AND t.org_id=o.org_id
 WHERE o.id=p_obs
$$;

CREATE FUNCTION mirv_agent.ensure_inventory_suggestion(p_org uuid,p_system uuid,p_obs uuid,p_operation text,
 p_asset uuid,p_source uuid,p_target uuid,p_key text,p_details jsonb) RETURNS uuid
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE existing mirv_agent.inventory_suggestions%ROWTYPE; new_id uuid;
 BEGIN
 SELECT * INTO existing FROM mirv_agent.inventory_suggestions
  WHERE org_id=p_org AND system_observation_id=p_system AND reason_key=p_key
   AND status IN ('suggested','confirmed','rejected')
  ORDER BY created_at DESC,id DESC LIMIT 1 FOR UPDATE;
 IF FOUND THEN
  IF existing.status IN ('confirmed','rejected')
   AND coalesce((existing.details->>'basis_absent')::boolean,false) THEN
   UPDATE mirv_agent.inventory_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp(),
    details=details||jsonb_build_object('stale_reason','basis_reappeared') WHERE id=existing.id;
  ELSIF existing.status='suggested' THEN
   IF existing.details IS DISTINCT FROM p_details
    OR existing.operation IS DISTINCT FROM p_operation
    OR existing.component_observation_id IS DISTINCT FROM p_obs
    OR existing.asset_id IS DISTINCT FROM p_asset
    OR existing.source_host_id IS DISTINCT FROM p_source
    OR existing.target_host_id IS DISTINCT FROM p_target THEN
    UPDATE mirv_agent.inventory_suggestions SET details=p_details,operation=p_operation,
     component_observation_id=p_obs,asset_id=p_asset,source_host_id=p_source,target_host_id=p_target,
     version=version+1,updated_at=clock_timestamp() WHERE id=existing.id;
   END IF;
   RETURN existing.id;
  ELSE
   RETURN existing.id;
  END IF;
 END IF;
 INSERT INTO mirv_agent.inventory_suggestions(org_id,system_observation_id,component_observation_id,
  operation,asset_id,source_host_id,target_host_id,reason_key,details)
 VALUES(p_org,p_system,p_obs,p_operation,p_asset,p_source,p_target,p_key,coalesce(p_details,'{}'::jsonb))
 RETURNING id INTO new_id;
 RETURN new_id;
 END
$$;

CREATE FUNCTION mirv_agent.reconcile_system(p_org uuid,p_system uuid) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE sys mirv_agent.observations%ROWTYPE; host mirv_inv.assets%ROWTYPE; comp record; child record;
  link_asset uuid; cand_ids uuid[]; cand_count integer; kept uuid[]:='{}'; sug_id uuid; key text; sug_details jsonb;
  linked_obs uuid; represented uuid; current_snap uuid;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT * INTO sys FROM mirv_agent.observations WHERE id=p_system AND org_id=p_org AND entity_kind='system';
 IF NOT FOUND THEN RETURN; END IF;
 SELECT a.* INTO host FROM mirv_agent.observation_assets m
  JOIN mirv_inv.assets a ON a.id=m.asset_id AND a.org_id=p_org AND a.archived_at IS NULL
   AND a.disposition='retained' AND a.kind IN ('server','pc','network','peripheral')
  WHERE m.observation_id=p_system AND m.org_id=p_org AND m.removed_at IS NULL
  ORDER BY m.created_at DESC LIMIT 1;
 IF NOT FOUND OR sys.match_state<>'matched' THEN
  UPDATE mirv_agent.inventory_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp(),
   details=details||jsonb_build_object('stale_reason','host_binding_unavailable')
   WHERE org_id=p_org AND system_observation_id=p_system AND status='suggested';
  RETURN;
 END IF;
 current_snap:=sys.last_snapshot_id;
 FOR comp IN SELECT o.* FROM mirv_agent.observations o
  WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM sys.agent_id
   AND o.last_snapshot_id=current_snap AND o.entity_kind='component'
  ORDER BY o.id LOOP
  IF comp.manual_action IN ('ignored','unlinked') THEN
   UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
    WHERE org_id=p_org AND observation_id=comp.id AND status='suggested';
   CONTINUE;
  END IF;
  link_asset:=NULL;
  SELECT m.asset_id INTO link_asset FROM mirv_agent.observation_assets m
   WHERE m.observation_id=comp.id AND m.org_id=p_org AND m.removed_at IS NULL LIMIT 1;
  SELECT coalesce(array_agg(DISTINCT a.id ORDER BY a.id),'{}'::uuid[]) INTO cand_ids
  FROM mirv_inv.assets a
  WHERE a.org_id=p_org AND a.archived_at IS NULL AND a.disposition='retained' AND a.kind='component'
   AND (
    EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
     WHERE i.observation_id=comp.id AND i.org_id=p_org AND i.strength='strong'
      AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,a.serial_number,a.inventory_number))
    OR (link_asset IS NOT NULL AND a.id=link_asset)
   );
  cand_count:=coalesce(cardinality(cand_ids),0);
  IF cand_count=1 THEN
   SELECT * INTO child FROM mirv_inv.assets WHERE id=cand_ids[1];
   IF child.parent_id IS NOT DISTINCT FROM host.id THEN
    IF link_asset IS DISTINCT FROM child.id THEN
     UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
      WHERE observation_id=comp.id AND removed_at IS NULL;
     INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence)
     VALUES(p_org,comp.id,child.id,'auto_strong',jsonb_build_object('reason','reconciled_existing_component'));
    END IF;
    UPDATE mirv_agent.observations SET match_state='matched',
     manual_action=CASE WHEN manual_action IN ('linked','created') THEN manual_action ELSE 'linked' END,
     version=CASE WHEN match_state='matched' AND manual_action IN ('linked','created') THEN version ELSE version+1 END
     WHERE id=comp.id;
    UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
     WHERE org_id=p_org AND observation_id=comp.id AND status='suggested';
   ELSIF child.parent_id IS NULL THEN
    UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
     WHERE observation_id=comp.id AND removed_at IS NULL;
    UPDATE mirv_agent.observations SET match_state='conflict',manual_action='',
     version=CASE WHEN match_state='conflict' AND manual_action='' THEN version ELSE version+1 END
     WHERE id=comp.id;
    UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
     WHERE org_id=p_org AND observation_id=comp.id AND status='suggested';
    key:='install:'||comp.id::text||':'||child.id::text||':'||host.id::text;
    sug_details:=mirv_agent.inventory_suggestion_details(comp.id,child.id,NULL,host.id,'appeared_standalone_asset');
    sug_id:=mirv_agent.ensure_inventory_suggestion(p_org,p_system,comp.id,'install_asset',
     child.id,NULL,host.id,key,sug_details);
    IF sug_id IS NOT NULL THEN kept:=array_append(kept,sug_id); END IF;
   ELSE
    UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
     WHERE observation_id=comp.id AND removed_at IS NULL;
    UPDATE mirv_agent.observations SET match_state='conflict',manual_action='',
     version=CASE WHEN match_state='conflict' AND manual_action='' THEN version ELSE version+1 END
     WHERE id=comp.id;
    UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
     WHERE org_id=p_org AND observation_id=comp.id AND status='suggested';
    key:='move:'||comp.id::text||':'||child.id::text||':'||child.parent_id::text||':'||host.id::text;
    sug_details:=mirv_agent.inventory_suggestion_details(comp.id,child.id,child.parent_id,host.id,'appeared_in_other_host');
    sug_id:=mirv_agent.ensure_inventory_suggestion(p_org,p_system,comp.id,'move_component',
     child.id,child.parent_id,host.id,key,sug_details);
    IF sug_id IS NOT NULL THEN kept:=array_append(kept,sug_id); END IF;
   END IF;
  ELSIF cand_count>1 THEN
   UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
    WHERE observation_id=comp.id AND removed_at IS NULL;
   UPDATE mirv_agent.observations SET match_state='ambiguous',manual_action='',
    version=CASE WHEN match_state='ambiguous' AND manual_action='' THEN version ELSE version+1 END
    WHERE id=comp.id;
   UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
    WHERE org_id=p_org AND observation_id=comp.id AND status='suggested';
  ELSE
   UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
    WHERE observation_id=comp.id AND removed_at IS NULL;
   IF EXISTS(SELECT 1 FROM mirv_agent.stock_suggestions g
    WHERE g.org_id=p_org AND g.observation_id=comp.id AND g.status='suggested' AND g.candidate_stock_item_id IS NOT NULL) THEN
    UPDATE mirv_agent.observations SET match_state='unmatched',manual_action='',
     version=CASE WHEN match_state='unmatched' AND manual_action='' THEN version ELSE version+1 END
     WHERE id=comp.id;
   ELSE
    UPDATE mirv_agent.observations SET match_state='unmatched',manual_action='',
     version=CASE WHEN match_state='unmatched' AND manual_action='' THEN version ELSE version+1 END
     WHERE id=comp.id;
    key:='accept:'||comp.id::text||':'||host.id::text;
    sug_details:=mirv_agent.inventory_suggestion_details(comp.id,NULL,NULL,host.id,'appeared_unaccounted_component');
    sug_id:=mirv_agent.ensure_inventory_suggestion(p_org,p_system,comp.id,'accept_component',
     NULL,NULL,host.id,key,sug_details);
    IF sug_id IS NOT NULL THEN kept:=array_append(kept,sug_id); END IF;
   END IF;
  END IF;
 END LOOP;
 FOR child IN SELECT a.* FROM mirv_inv.assets a
  WHERE a.org_id=p_org AND a.parent_id=host.id AND a.archived_at IS NULL
   AND a.disposition='retained' AND a.kind='component' ORDER BY a.id LOOP
  represented:=NULL;
  SELECT o.id INTO represented FROM mirv_agent.observations o
   WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM sys.agent_id
    AND o.last_snapshot_id=current_snap AND o.entity_kind='component'
    AND o.manual_action NOT IN ('ignored','unlinked')
    AND (EXISTS(SELECT 1 FROM mirv_agent.observation_assets m
         WHERE m.observation_id=o.id AND m.org_id=p_org AND m.removed_at IS NULL AND m.asset_id=child.id)
     OR EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
         WHERE i.observation_id=o.id AND i.org_id=p_org AND i.strength='strong'
          AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,child.serial_number,child.inventory_number)))
   ORDER BY o.id LIMIT 1;
  IF represented IS NOT NULL THEN CONTINUE; END IF;
  IF EXISTS(SELECT 1 FROM mirv_agent.inventory_suggestions g
   WHERE g.org_id=p_org AND g.asset_id=child.id AND g.operation='move_component'
    AND g.source_host_id=host.id AND g.status='suggested') THEN CONTINUE; END IF;
  linked_obs:=NULL;
  SELECT m.observation_id INTO linked_obs FROM mirv_agent.observation_assets m
   JOIN mirv_agent.observations o ON o.id=m.observation_id AND o.org_id=m.org_id
   WHERE m.org_id=p_org AND m.asset_id=child.id AND m.removed_at IS NULL AND o.entity_kind='component'
   ORDER BY o.last_seen_at DESC,o.id DESC LIMIT 1;
  IF linked_obs IS NULL THEN
   SELECT o.id INTO linked_obs FROM mirv_agent.observations o
    WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM sys.agent_id AND o.entity_kind='component'
     AND EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
      WHERE i.observation_id=o.id AND i.org_id=p_org AND i.strength='strong'
       AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,child.serial_number,child.inventory_number))
    ORDER BY o.last_seen_at DESC,o.id DESC LIMIT 1;
  END IF;
  key:='remove:'||coalesce(linked_obs::text,'')||':'||child.id::text||':'||host.id::text;
  sug_details:=mirv_agent.inventory_suggestion_details(coalesce(linked_obs,sys.id),child.id,host.id,NULL,'missing_from_host');
  sug_id:=mirv_agent.ensure_inventory_suggestion(p_org,p_system,linked_obs,'remove_component',
   child.id,host.id,NULL,key,sug_details);
  IF sug_id IS NOT NULL THEN kept:=array_append(kept,sug_id); END IF;
  IF linked_obs IS NOT NULL THEN
   UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
    WHERE org_id=p_org AND observation_id=linked_obs AND status='suggested';
  END IF;
 END LOOP;
 UPDATE mirv_agent.inventory_suggestions SET details=details||jsonb_build_object('basis_absent',true),
  updated_at=clock_timestamp()
  WHERE org_id=p_org AND system_observation_id=p_system AND status IN ('confirmed','rejected')
   AND NOT (id=ANY(kept)) AND coalesce((details->>'basis_absent')::boolean,false)=false;
 UPDATE mirv_agent.inventory_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp(),
  details=details||jsonb_build_object('stale_reason','basis_removed')
  WHERE org_id=p_org AND system_observation_id=p_system AND status='suggested'
   AND NOT (id=ANY(kept));
 UPDATE mirv_agent.inventory_suggestions rm SET status='stale',version=rm.version+1,updated_at=clock_timestamp(),
  details=rm.details||jsonb_build_object('stale_reason','move_proposed')
  WHERE rm.org_id=p_org AND rm.status='suggested' AND rm.operation='remove_component'
   AND EXISTS(SELECT 1 FROM mirv_agent.inventory_suggestions mv
    WHERE mv.org_id=p_org AND mv.status='suggested' AND mv.operation='move_component'
     AND mv.asset_id=rm.asset_id AND mv.source_host_id=rm.source_host_id);
 END
$$;

ALTER FUNCTION mirv_agent.process_observations(uuid,uuid,uuid,jsonb) RENAME TO process_observations_base;
CREATE FUNCTION mirv_agent.process_observations(p_org uuid,p_agent uuid,p_snapshot uuid,p_observations jsonb) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE rr record;
 BEGIN
 PERFORM mirv_agent.process_observations_base(p_org,p_agent,p_snapshot,p_observations);
 FOR rr IN SELECT o.id FROM mirv_agent.observations o
  WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM p_agent
   AND o.last_snapshot_id=p_snapshot AND o.entity_kind='system' LOOP
  PERFORM mirv_agent.reconcile_system(p_org,rr.id);
 END LOOP;
 END
$$;

ALTER FUNCTION mirv_agent.apply_auto_create(uuid,uuid,uuid,uuid,text,uuid) RENAME TO apply_auto_create_base;
CREATE FUNCTION mirv_agent.apply_auto_create(p_org uuid,p_snapshot uuid,p_agent uuid,p_imported uuid,p_source text,p_sample uuid) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE rr record;
 BEGIN
 PERFORM mirv_agent.apply_auto_create_base(p_org,p_snapshot,p_agent,p_imported,p_source,p_sample);
 FOR rr IN SELECT o.id FROM mirv_agent.observations o
  WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM p_agent
   AND o.last_snapshot_id=p_snapshot AND o.entity_kind='system' LOOP
  PERFORM mirv_agent.reconcile_system(p_org,rr.id);
 END LOOP;
 END
$$;

ALTER FUNCTION mirv_agent.discovered_match(bytea,uuid,text,uuid,text,integer) RENAME TO discovered_match_base;
CREATE FUNCTION mirv_agent.discovered_match(p_token bytea,p_id uuid,p_action text,p_asset uuid,p_key text,p_version integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; replay boolean:=false; result jsonb; obs mirv_agent.observations%ROWTYPE; sys_id uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NOT NULL AND p_key IS NOT NULL THEN
  SELECT EXISTS(SELECT 1 FROM mirv_agent.agent_requests q
   WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key) INTO replay;
 END IF;
 result:=mirv_agent.discovered_match_base(p_token,p_id,p_action,p_asset,p_key,p_version);
 IF replay THEN RETURN result; END IF;
 SELECT * INTO obs FROM mirv_agent.observations WHERE id=p_id;
 IF NOT FOUND THEN RETURN result; END IF;
 IF obs.entity_kind='system' THEN
  PERFORM mirv_agent.reconcile_system(obs.org_id,obs.id);
 ELSE
  IF p_action IN ('ignore','unlink') THEN
   UPDATE mirv_agent.inventory_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp(),
    details=details||jsonb_build_object('stale_reason','manual_decision')
    WHERE org_id=obs.org_id AND component_observation_id=obs.id AND status='suggested';
  END IF;
  SELECT s.id INTO sys_id FROM mirv_agent.observations s
   WHERE s.org_id=obs.org_id AND s.entity_kind='system'
    AND s.agent_id IS NOT DISTINCT FROM obs.agent_id
    AND s.last_snapshot_id=obs.last_snapshot_id ORDER BY s.id LIMIT 1;
  IF sys_id IS NOT NULL THEN PERFORM mirv_agent.reconcile_system(obs.org_id,sys_id); END IF;
 END IF;
 RETURN result;
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.observation_json(p_id uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT jsonb_build_object('id',o.id,'org_id',o.org_id,'agent_id',o.agent_id,
  'snapshot_id',o.last_snapshot_id,'first_snapshot_id',o.snapshot_id,'entity_kind',o.entity_kind,
  'facts',o.facts,'match_state',o.match_state,'manual_action',o.manual_action,
  'primary_adopted_at',o.primary_adopted_at,'primary_adopted',o.primary_adopted_at IS NOT NULL,
  'version',o.version,'first_seen_at',o.first_seen_at,'last_seen_at',o.last_seen_at,
  'source',s.source,'snapshot_collected_at',s.collected_at,'snapshot_received_at',s.received_at,'snapshot_sample_id',s.sample_id,
  'identifiers',(SELECT coalesce(jsonb_agg(jsonb_build_object('kind',i.kind,'value',i.value_normalized,'strength',i.strength,'source_key',i.source_key) ORDER BY i.strength DESC,i.kind,i.value_normalized),'[]'::jsonb) FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id),
  'strong_identifiers',(SELECT coalesce(jsonb_agg(jsonb_build_object('kind',i.kind,'value',i.value_normalized) ORDER BY i.kind,i.value_normalized),'[]'::jsonb) FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id AND i.strength='strong'),
  'candidates',mirv_agent.asset_candidates(o.org_id,o.id),
  'matches',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',m.id,'asset_id',m.asset_id,'asset_name',a.name,'match_type',m.match_type,'evidence',m.evidence,'created_by',m.created_by,'created_at',m.created_at) ORDER BY m.created_at DESC),'[]'::jsonb) FROM mirv_agent.observation_assets m JOIN mirv_inv.assets a ON a.id=m.asset_id AND a.org_id=o.org_id AND a.archived_at IS NULL AND a.disposition='retained' WHERE m.observation_id=o.id AND m.org_id=o.org_id AND m.removed_at IS NULL),
  'discrepancies',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',d.id,'asset_id',CASE WHEN a.id IS NOT NULL THEN d.asset_id END,'kind',d.kind,'severity',d.severity,'status',d.status,'details',d.details,'version',d.version,'created_at',d.created_at) ORDER BY d.created_at DESC),'[]'::jsonb) FROM mirv_agent.discrepancies d LEFT JOIN mirv_inv.assets a ON a.id=d.asset_id AND a.org_id=o.org_id WHERE d.observation_id=o.id),
  'stock_suggestions',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',g.id,'status',g.status,'serial_normalized',g.serial_normalized,'candidate_asset_id',CASE WHEN a.id IS NOT NULL THEN g.candidate_asset_id END,'candidate_stock_item_id',CASE WHEN si.id IS NOT NULL THEN g.candidate_stock_item_id END,'candidate_stock_item_name',si.name,'version',g.version,'details',g.details) ORDER BY g.created_at DESC),'[]'::jsonb) FROM mirv_agent.stock_suggestions g LEFT JOIN mirv_inv.assets a ON a.id=g.candidate_asset_id AND a.org_id=o.org_id LEFT JOIN mirv_inv.stock_items si ON si.id=g.candidate_stock_item_id AND si.org_id=o.org_id WHERE g.observation_id=o.id),
  'inventory_suggestions',(SELECT coalesce(jsonb_agg(jsonb_build_object(
   'id',g.id,'org_id',g.org_id,'system_observation_id',g.system_observation_id,
   'component_observation_id',g.component_observation_id,'operation',g.operation,
   'asset_id',CASE WHEN a.id IS NOT NULL THEN g.asset_id END,'asset_name',a.name,'asset_serial_number',a.serial_number,
   'source_host_id',CASE WHEN sh.id IS NOT NULL THEN g.source_host_id END,'source_host_name',sh.name,
   'target_host_id',CASE WHEN th.id IS NOT NULL THEN g.target_host_id END,'target_host_name',th.name,
   'status',g.status,'version',g.version,'details',g.details,'created_at',g.created_at,'updated_at',g.updated_at,
   'resolved_by',g.resolved_by,'resolved_at',g.resolved_at) ORDER BY g.created_at DESC,g.id),'[]'::jsonb)
   FROM mirv_agent.inventory_suggestions g
   LEFT JOIN mirv_inv.assets a ON a.id=g.asset_id AND a.org_id=g.org_id
   LEFT JOIN mirv_inv.assets sh ON sh.id=g.source_host_id AND sh.org_id=g.org_id
   LEFT JOIN mirv_inv.assets th ON th.id=g.target_host_id AND th.org_id=g.org_id
   WHERE g.org_id=o.org_id AND (g.system_observation_id=o.id OR g.component_observation_id=o.id)))
 FROM mirv_agent.observations o JOIN mirv_agent.snapshots s ON s.id=o.last_snapshot_id WHERE o.id=p_id
$$;

CREATE FUNCTION mirv_agent.inventory_suggestions_list(p_token bytea,p_org uuid,p_status text,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_status IS NULL OR p_status NOT IN ('','suggested','confirmed','rejected','stale')
  OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(jsonb_build_object(
  'id',g.id,'org_id',g.org_id,'system_observation_id',g.system_observation_id,
  'component_observation_id',g.component_observation_id,'operation',g.operation,
  'asset_id',CASE WHEN a.id IS NOT NULL THEN g.asset_id END,'asset_name',a.name,'asset_serial_number',a.serial_number,
  'source_host_id',CASE WHEN sh.id IS NOT NULL THEN g.source_host_id END,'source_host_name',sh.name,
  'target_host_id',CASE WHEN th.id IS NOT NULL THEN g.target_host_id END,'target_host_name',th.name,
  'status',g.status,'version',g.version,'details',g.details,'created_at',g.created_at,'updated_at',g.updated_at,
  'resolved_by',g.resolved_by,'resolved_at',g.resolved_at,
  'hostname',coalesce(s.facts->>'hostname',s.facts->>'name',''),
  'component',coalesce(c.facts->>'component','')) ORDER BY g.created_at DESC,g.id),'[]'::jsonb)
 FROM (SELECT * FROM mirv_agent.inventory_suggestions g
  WHERE (p_org IS NULL OR g.org_id=p_org) AND mirv_dir.org_role(actor,g.org_id) IS NOT NULL
   AND (p_status='' OR g.status=p_status)
  ORDER BY g.created_at DESC,g.id LIMIT 100 OFFSET p_offset) g
 LEFT JOIN mirv_inv.assets a ON a.id=g.asset_id AND a.org_id=g.org_id
 LEFT JOIN mirv_inv.assets sh ON sh.id=g.source_host_id AND sh.org_id=g.org_id
 LEFT JOIN mirv_inv.assets th ON th.id=g.target_host_id AND th.org_id=g.org_id
 LEFT JOIN mirv_agent.observations s ON s.id=g.system_observation_id AND s.org_id=g.org_id
 LEFT JOIN mirv_agent.observations c ON c.id=g.component_observation_id AND c.org_id=g.org_id);
 END
$$;

CREATE FUNCTION mirv_agent.inventory_suggestion_resolve(p_token bytea,p_id uuid,p_action text,p_key text,p_version integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; g mirv_agent.inventory_suggestions%ROWTYPE; role_name text; fp bytea;
  prior mirv_agent.agent_requests%ROWTYPE; result jsonb; sys mirv_agent.observations%ROWTYPE;
  comp mirv_agent.observations%ROWTYPE; asset mirv_inv.assets%ROWTYPE; source_host mirv_inv.assets%ROWTYPE;
  target_host mirv_inv.assets%ROWTYPE; system_host_id uuid; expected_host uuid; valid boolean:=true;
  stale_reason text:=''; inv_result jsonb; resolved_asset uuid; cand_ids uuid[]; comp_id uuid; affected uuid[];
  sig text; payload jsonb; item jsonb;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_action IS NULL OR p_action NOT IN ('confirm','reject')
  OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
  OR p_version IS NULL OR p_version NOT BETWEEN 0 AND 2147483646
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO g FROM mirv_agent.inventory_suggestions WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,g.org_id);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF EXISTS(SELECT 1 FROM mirv.organizations WHERE id=g.org_id AND archived_at IS NOT NULL) THEN
  RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.inventory_suggestion.resolve',p_id,p_action,p_version)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.inventory_suggestion.resolve' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF p_version>0 AND g.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF g.status<>'suggested' THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 IF p_action='reject' THEN
  UPDATE mirv_agent.inventory_suggestions SET status='rejected',version=version+1,updated_at=clock_timestamp(),
   resolved_by=actor,resolved_at=clock_timestamp() WHERE id=p_id RETURNING * INTO g;
  result:=jsonb_build_object('id',g.id,'org_id',g.org_id,'operation',g.operation,'status',g.status,
   'version',g.version,'resolved_by',g.resolved_by,'resolved_at',g.resolved_at);
  INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
  VALUES('user',actor,g.org_id,'agent.inventory_suggestion.resolve',p_key,fp,result);
  PERFORM mirv_agent.record_event(g.org_id,NULL,'user',actor,'agent.inventory_suggestion.reject',
   'agent_inventory_suggestion',p_id,'{}');
  PERFORM mirv_agent.record_audit(g.org_id,'user',actor,'agent.inventory_suggestion.reject',
   'agent_inventory_suggestion',p_id,'{}');
  RETURN result;
 END IF;
 SELECT * INTO sys FROM mirv_agent.observations WHERE id=g.system_observation_id AND org_id=g.org_id FOR UPDATE;
 IF NOT FOUND OR sys.entity_kind<>'system' THEN valid:=false; stale_reason:='system_observation_missing'; END IF;
 IF valid THEN
  SELECT a.id INTO system_host_id FROM mirv_agent.observation_assets m
   JOIN mirv_inv.assets a ON a.id=m.asset_id AND a.org_id=g.org_id AND a.archived_at IS NULL
    AND a.disposition='retained' AND a.kind IN ('server','pc','network','peripheral')
   WHERE m.observation_id=sys.id AND m.org_id=g.org_id AND m.removed_at IS NULL
   ORDER BY m.created_at DESC LIMIT 1;
  expected_host:=CASE WHEN g.operation='remove_component' THEN g.source_host_id ELSE g.target_host_id END;
  IF sys.match_state<>'matched' OR system_host_id IS DISTINCT FROM expected_host THEN
   valid:=false; stale_reason:='host_binding_changed'; END IF;
 END IF;
 comp_id:=g.component_observation_id;
 IF valid AND comp_id IS NOT NULL THEN
  SELECT * INTO comp FROM mirv_agent.observations WHERE id=comp_id AND org_id=g.org_id FOR UPDATE;
  IF NOT FOUND OR comp.entity_kind<>'component' OR comp.manual_action IN ('ignored','unlinked') THEN
   valid:=false; stale_reason:='observation_changed'; END IF;
 END IF;
 IF valid AND g.operation IN ('install_asset','move_component','accept_component') THEN
  IF comp_id IS NULL OR comp.id IS NULL THEN valid:=false; stale_reason:='observation_missing';
  ELSIF comp.last_snapshot_id IS DISTINCT FROM sys.last_snapshot_id THEN
   valid:=false; stale_reason:='observation_changed'; END IF;
 END IF;
 IF valid AND g.operation='install_asset' THEN
  IF g.asset_id IS NULL OR g.target_host_id IS NULL THEN valid:=false; stale_reason:='target_unavailable';
  ELSE
   SELECT * INTO asset FROM mirv_inv.assets WHERE id=g.asset_id AND org_id=g.org_id
    AND archived_at IS NULL AND disposition='retained' AND kind='component' FOR UPDATE;
   IF NOT FOUND THEN valid:=false; stale_reason:='source_changed';
   ELSE
    SELECT * INTO target_host FROM mirv_inv.assets WHERE id=g.target_host_id AND org_id=g.org_id
     AND archived_at IS NULL AND disposition='retained' AND kind IN ('server','pc','network','peripheral') FOR UPDATE;
    IF NOT FOUND THEN valid:=false; stale_reason:='target_unavailable';
    ELSIF asset.parent_id IS NOT NULL THEN valid:=false; stale_reason:='source_changed';
    ELSIF NOT EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
     WHERE i.observation_id=comp.id AND i.org_id=g.org_id AND i.strength='strong'
      AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,asset.serial_number,asset.inventory_number))
    THEN valid:=false; stale_reason:='identifier_mismatch';
    ELSE
     inv_result:=mirv_inv.lifecycle(p_token,g.org_id,asset.id,asset.version,p_key,'move',
      jsonb_build_object('target_id',target_host.id,'target_version',target_host.version));
     resolved_asset:=asset.id;
    END IF;
   END IF;
  END IF;
 ELSIF valid AND g.operation='move_component' THEN
  IF g.asset_id IS NULL OR g.source_host_id IS NULL OR g.target_host_id IS NULL OR g.source_host_id=g.target_host_id THEN
   valid:=false; stale_reason:='target_unavailable';
  ELSE
   SELECT * INTO asset FROM mirv_inv.assets WHERE id=g.asset_id AND org_id=g.org_id
    AND archived_at IS NULL AND disposition='retained' AND kind='component' FOR UPDATE;
   IF NOT FOUND THEN valid:=false; stale_reason:='source_changed';
   ELSE
    SELECT * INTO source_host FROM mirv_inv.assets WHERE id=g.source_host_id AND org_id=g.org_id
     AND archived_at IS NULL AND disposition='retained' AND kind IN ('server','pc','network','peripheral') FOR UPDATE;
    IF NOT FOUND OR asset.parent_id IS DISTINCT FROM g.source_host_id THEN valid:=false; stale_reason:='source_changed';
    ELSE
     SELECT * INTO target_host FROM mirv_inv.assets WHERE id=g.target_host_id AND org_id=g.org_id
      AND archived_at IS NULL AND disposition='retained' AND kind IN ('server','pc','network','peripheral') FOR UPDATE;
     IF NOT FOUND THEN valid:=false; stale_reason:='target_unavailable';
     ELSIF NOT EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
      WHERE i.observation_id=comp.id AND i.org_id=g.org_id AND i.strength='strong'
       AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,asset.serial_number,asset.inventory_number))
     THEN valid:=false; stale_reason:='identifier_mismatch';
     ELSE
      inv_result:=mirv_inv.lifecycle(p_token,g.org_id,asset.id,asset.version,p_key,'move',
       jsonb_build_object('source_version',source_host.version,'target_id',target_host.id,
        'target_version',target_host.version));
      resolved_asset:=asset.id;
     END IF;
    END IF;
   END IF;
  END IF;
 ELSIF valid AND g.operation='remove_component' THEN
  IF g.asset_id IS NULL OR g.source_host_id IS NULL THEN valid:=false; stale_reason:='source_unavailable';
  ELSE
   SELECT * INTO asset FROM mirv_inv.assets WHERE id=g.asset_id AND org_id=g.org_id
    AND archived_at IS NULL AND disposition='retained' AND kind='component' FOR UPDATE;
   IF NOT FOUND THEN valid:=false; stale_reason:='source_changed';
   ELSE
    SELECT * INTO source_host FROM mirv_inv.assets WHERE id=g.source_host_id AND org_id=g.org_id
     AND archived_at IS NULL AND disposition='retained' AND kind IN ('server','pc','network','peripheral') FOR UPDATE;
    IF NOT FOUND OR asset.parent_id IS DISTINCT FROM g.source_host_id THEN valid:=false; stale_reason:='source_changed';
    ELSIF EXISTS(SELECT 1 FROM mirv_agent.observations o
     WHERE o.org_id=g.org_id AND o.agent_id IS NOT DISTINCT FROM sys.agent_id
      AND o.last_snapshot_id=sys.last_snapshot_id AND o.entity_kind='component'
      AND o.manual_action NOT IN ('ignored','unlinked')
      AND (EXISTS(SELECT 1 FROM mirv_agent.observation_assets m WHERE m.observation_id=o.id
           AND m.org_id=g.org_id AND m.removed_at IS NULL AND m.asset_id=asset.id)
       OR EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id
           AND i.org_id=g.org_id AND i.strength='strong'
           AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,asset.serial_number,asset.inventory_number))))
    THEN valid:=false; stale_reason:='component_now_observed';
    ELSE
     inv_result:=mirv_inv.lifecycle(p_token,g.org_id,asset.id,asset.version,p_key,'move',
      jsonb_build_object('source_version',source_host.version,'allocation','warehouse'));
     resolved_asset:=asset.id;
    END IF;
   END IF;
  END IF;
 ELSIF valid AND g.operation='accept_component' THEN
  IF comp_id IS NULL OR comp.id IS NULL OR g.target_host_id IS NULL THEN valid:=false; stale_reason:='target_unavailable';
  ELSE
   SELECT * INTO target_host FROM mirv_inv.assets WHERE id=g.target_host_id AND org_id=g.org_id
    AND archived_at IS NULL AND disposition='retained' AND kind IN ('server','pc','network','peripheral') FOR UPDATE;
   IF NOT FOUND THEN valid:=false; stale_reason:='target_unavailable';
   ELSE
    IF g.details->>'facts_hash' IS DISTINCT FROM md5(comp.facts::text) THEN
     valid:=false; stale_reason:='facts_changed';
    ELSE
     SELECT coalesce(string_agg(i.kind||':'||i.value_normalized,',' ORDER BY i.kind,i.value_normalized),'')
      INTO sig FROM mirv_agent.observation_identifiers i WHERE i.observation_id=comp.id AND i.org_id=g.org_id;
     IF g.details->>'identifier_signature' IS DISTINCT FROM sig THEN
      valid:=false; stale_reason:='identifiers_changed';
     ELSIF EXISTS(SELECT 1 FROM mirv_agent.observation_assets m
      WHERE m.observation_id=comp.id AND m.org_id=g.org_id AND m.removed_at IS NULL) THEN
      valid:=false; stale_reason:='component_now_linked';
     ELSE
      SELECT coalesce(array_agg(DISTINCT a.id ORDER BY a.id),'{}'::uuid[]) INTO cand_ids
      FROM mirv_inv.assets a
      WHERE a.org_id=g.org_id AND a.archived_at IS NULL AND a.disposition='retained' AND a.kind='component'
       AND EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
        WHERE i.observation_id=comp.id AND i.org_id=g.org_id AND i.strength='strong'
         AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,a.serial_number,a.inventory_number));
      IF coalesce(cardinality(cand_ids),0)>0 THEN
       valid:=false; stale_reason:='existing_component_changed';
      ELSE
       payload:=mirv_agent.primary_component_payload(comp.id);
       inv_result:=mirv_inv.primary_inventory('user',actor,g.org_id,target_host.id,'{}'::jsonb,
        jsonb_build_array(payload));
       item:=inv_result->'components'->0;
       IF item IS NULL OR item->>'asset_id' IS NULL THEN
        valid:=false; stale_reason:='existing_component_changed';
       ELSE
        resolved_asset:=(item->>'asset_id')::uuid;
       END IF;
      END IF;
     END IF;
    END IF;
   END IF;
  END IF;
 END IF;
 IF NOT valid THEN
  UPDATE mirv_agent.inventory_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp(),
   details=details||jsonb_build_object('stale_reason',stale_reason),resolved_by=NULL,resolved_at=NULL
   WHERE id=g.id RETURNING * INTO g;
  result:=jsonb_build_object('id',g.id,'org_id',g.org_id,'operation',g.operation,'status','stale',
   'version',g.version,'stale_reason',stale_reason,'resolved_by',NULL,'resolved_at',NULL);
  INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
  VALUES('user',actor,g.org_id,'agent.inventory_suggestion.resolve',p_key,fp,result);
  PERFORM mirv_agent.record_event(g.org_id,NULL,'system',NULL,'agent.inventory_suggestion.stale',
   'agent_inventory_suggestion',p_id,jsonb_build_object('reason',stale_reason));
  PERFORM mirv_agent.record_audit(g.org_id,'system',NULL,'agent.inventory_suggestion.stale',
   'agent_inventory_suggestion',p_id,jsonb_build_object('reason',stale_reason));
  RETURN result;
 END IF;
 IF g.operation='accept_component' THEN
  PERFORM mirv_agent.apply_primary_result(g.org_id,sys.id,target_host.id,'user',actor,
   inv_result,'manual','inventory_suggestion_accept');
 ELSIF g.operation IN ('install_asset','move_component') THEN
  SELECT coalesce(array_agg(observation_id),'{}'::uuid[]) INTO affected
   FROM mirv_agent.observation_assets WHERE org_id=g.org_id AND asset_id=resolved_asset
    AND removed_at IS NULL AND observation_id<>comp_id;
  UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
   WHERE org_id=g.org_id AND asset_id=resolved_asset AND removed_at IS NULL AND observation_id<>comp_id;
  IF coalesce(cardinality(affected),0)>0 THEN
   UPDATE mirv_agent.observations SET match_state='unmatched',manual_action='',version=version+1
    WHERE org_id=g.org_id AND id=ANY(affected) AND manual_action NOT IN ('ignored','unlinked');
  END IF;
  UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
   WHERE observation_id=comp_id AND removed_at IS NULL;
  INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence,created_by)
  VALUES(g.org_id,comp_id,resolved_asset,'manual',
   jsonb_build_object('actor_id',actor,'action','inventory_suggestion_confirm','suggestion_id',g.id,
    'operation',g.operation),actor);
  UPDATE mirv_agent.observations SET match_state='matched',manual_action='linked',version=version+1
   WHERE id=comp_id AND org_id=g.org_id;
  UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
   WHERE org_id=g.org_id AND observation_id=comp_id AND status='suggested';
 ELSIF g.operation='remove_component' THEN
  SELECT coalesce(array_agg(observation_id),'{}'::uuid[]) INTO affected
   FROM mirv_agent.observation_assets WHERE org_id=g.org_id AND asset_id=resolved_asset AND removed_at IS NULL;
  UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
   WHERE org_id=g.org_id AND asset_id=resolved_asset AND removed_at IS NULL;
  IF coalesce(cardinality(affected),0)>0 THEN
   UPDATE mirv_agent.observations SET match_state='unmatched',manual_action='',version=version+1
    WHERE org_id=g.org_id AND id=ANY(affected) AND manual_action NOT IN ('ignored','unlinked');
  END IF;
  UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
   WHERE org_id=g.org_id AND status='suggested' AND observation_id=ANY(affected);
 END IF;
 UPDATE mirv_agent.inventory_suggestions SET status='confirmed',version=version+1,updated_at=clock_timestamp(),
  details=details||jsonb_build_object('asset_id',resolved_asset,'operation',g.operation,'inventory_result',coalesce(inv_result,'{}'::jsonb)),
  resolved_by=actor,resolved_at=clock_timestamp() WHERE id=g.id RETURNING * INTO g;
 IF g.operation IN ('install_asset','move_component','remove_component') THEN
  UPDATE mirv_agent.inventory_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp(),
   details=details||jsonb_build_object('stale_reason','asset_operation_confirmed')
   WHERE org_id=g.org_id AND asset_id=resolved_asset AND status='suggested' AND id<>g.id
    AND operation IN ('install_asset','move_component','remove_component');
 END IF;
 result:=jsonb_build_object('id',g.id,'org_id',g.org_id,'operation',g.operation,'status','confirmed',
  'version',g.version,'resolved_by',g.resolved_by,'resolved_at',g.resolved_at,'asset_id',resolved_asset,
  'source_host_id',g.source_host_id,'target_host_id',g.target_host_id,
  'inventory_result',coalesce(inv_result,'{}'::jsonb));
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,g.org_id,'agent.inventory_suggestion.resolve',p_key,fp,result);
 PERFORM mirv_agent.record_event(g.org_id,NULL,'user',actor,'agent.inventory_suggestion.confirm',
  'agent_inventory_suggestion',p_id,jsonb_build_object('operation',g.operation,'asset_id',resolved_asset));
 PERFORM mirv_agent.record_audit(g.org_id,'user',actor,'agent.inventory_suggestion.confirm',
  'agent_inventory_suggestion',p_id,jsonb_build_object('operation',g.operation,'asset_id',resolved_asset));
 PERFORM mirv_agent.reconcile_system(g.org_id,g.system_observation_id);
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
 AND NOT(c.conrelid='mirv_agent.agent_policies'::regclass AND c.conname='agent_policies_org_id_fkey')
 AND NOT(c.conrelid='mirv_agent.inventory_suggestions'::regclass AND c.conname='inventory_suggestions_org_id_fkey'))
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
 DELETE FROM mirv_agent.inventory_suggestions WHERE org_id=p_id;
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

REVOKE ALL ON FUNCTION mirv_agent.inventory_suggestion_details(uuid,uuid,uuid,uuid,text),
 mirv_agent.ensure_inventory_suggestion(uuid,uuid,uuid,text,uuid,uuid,uuid,text,jsonb),
 mirv_agent.reconcile_system(uuid,uuid),
 mirv_agent.process_observations(uuid,uuid,uuid,jsonb),
 mirv_agent.apply_auto_create(uuid,uuid,uuid,uuid,text,uuid),
 mirv_agent.inventory_suggestion_resolve(bytea,uuid,text,text,integer) FROM PUBLIC,mirv_runtime;
REVOKE ALL ON FUNCTION mirv_agent.inventory_suggestions_list(bytea,uuid,text,integer),
 mirv_agent.discovered_match(bytea,uuid,text,uuid,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.inventory_suggestions_list(bytea,uuid,text,integer),
 mirv_agent.discovered_match(bytea,uuid,text,uuid,text,integer),
 mirv_agent.inventory_suggestion_resolve(bytea,uuid,text,text,integer) TO mirv_runtime;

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
  'agent.discovered','agent.discrepancies','agent.stock_suggestions','agent.inventory_suggestions','agent.policy_get',
  'agent.schedule_write','agent.group_write','agent.request_create','agent.request_bulk','agent.request_cancel',
  'agent.discovered_match','agent.discrepancy_resolve','agent.stock_suggestion_resolve','agent.inventory_suggestion_resolve','agent.policy_put')
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 org:=nullif(p_args->>'org_id','')::uuid;
 IF org IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 need_write:=p_action IN ('agent.schedule_write','agent.group_write','agent.request_create','agent.request_bulk','agent.request_cancel',
  'agent.discovered_match','agent.discrepancy_resolve','agent.stock_suggestion_resolve','agent.inventory_suggestion_resolve','agent.policy_put');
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
 ELSIF p_action='agent.inventory_suggestion_resolve' THEN
  IF obj_id IS NULL OR NOT EXISTS(SELECT 1 FROM mirv_agent.inventory_suggestions g WHERE g.id=obj_id AND g.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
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
 ELSIF p_action='agent.inventory_suggestions' THEN
  result:=mirv_agent.inventory_suggestions_list(temporary,org,coalesce(p_args->>'status',''),offset_value);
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
 ELSIF p_action='agent.inventory_suggestion_resolve' THEN
  result:=mirv_agent.inventory_suggestion_resolve(temporary,obj_id,p_args->>'action',p_args->>'request_key',coalesce((p_args->>'version')::integer,0));
 ELSE
  result:=mirv_agent.agent_policy_put(temporary,org,(p_args->>'auto_create_unrecorded')::boolean,coalesce((p_args->>'retention_days')::integer,365),coalesce((p_args->>'version')::integer,0),p_args->>'request_key');
 END IF;
 DELETE FROM mirv_auth.sessions WHERE token_hash=temporary;
 UPDATE mirv_auth.integration_tokens SET last_used_at=clock_timestamp() WHERE token_hash=p_hash;
 INSERT INTO mirv_auth.integration_audit(token_id,user_id,org_id,action) VALUES(tid,actor,org,'mcp.'||p_action);
 RETURN result;
 END
$$;
