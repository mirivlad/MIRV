-- TMS #222 owner review 26.12 after 561f895: three targeted fixes.
-- 1) Incomplete snapshots never prove component absence; remove confirmation
--    checks snapshot completeness and ignored/unlinked observations count as present.
-- 2) Known PC re-registration/order changes match serial-less components to
--    remaining children of that PC by normalized primary payload name/locator,
--    track occupied assets and compare indistinguishable group multiplicity.
-- 3) Confirmed manual component links take precedence over automatic
--    candidates; invalid links become explicit conflict and valid links keep
--    their chosen asset when a lifecycle move/install proposal is emitted.
CREATE FUNCTION mirv_agent.snapshot_incomplete(p_snapshot uuid) RETURNS boolean
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT coalesce((SELECT (
  coalesce(jsonb_array_length(s.summary->'errors'),0)>0
  OR EXISTS(SELECT 1 FROM jsonb_array_elements(coalesce(s.summary->'warnings','[]'::jsonb)) w
   WHERE coalesce(w->>'code','') LIKE 'collector.%')
 ) FROM mirv_agent.snapshots s WHERE s.id=p_snapshot),false)
$$;

CREATE FUNCTION mirv_agent.component_payload_key(p_obs uuid) RETURNS text
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT mirv_agent.normalize_text_key(mirv_agent.primary_component_payload(p_obs)->>'name')
$$;

CREATE FUNCTION mirv_agent.observation_asset_compatible(p_obs uuid,p_asset uuid) RETURNS boolean
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT EXISTS(
  SELECT 1 FROM mirv_agent.observations o
  JOIN mirv_inv.assets a ON a.id=p_asset AND a.org_id=o.org_id
  WHERE o.id=p_obs AND a.kind='component' AND a.archived_at IS NULL AND a.disposition='retained'
   AND (
    NOT EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
     WHERE i.observation_id=o.id AND i.org_id=o.org_id AND i.strength='strong')
    OR (mirv_agent.normalize_identifier('serial',a.serial_number)=''
     AND mirv_agent.normalize_identifier('inventory_number',a.inventory_number)='')
    OR (
     EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
      WHERE i.observation_id=o.id AND i.org_id=o.org_id AND i.strength='strong'
       AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,a.serial_number,a.inventory_number))
     AND NOT (
      mirv_agent.normalize_identifier('serial',a.serial_number)<>''
      AND EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
       WHERE i.observation_id=o.id AND i.org_id=o.org_id AND i.strength='strong'
        AND i.kind='serial' AND i.value_normalized<>mirv_agent.normalize_identifier('serial',a.serial_number))
     )
    )
   )
 )
$$;

CREATE OR REPLACE FUNCTION mirv_inv.primary_inventory(p_actor_type text,p_actor uuid,p_org uuid,p_host_id uuid,p_host_fields jsonb,p_components jsonb)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE host mirv_inv.assets%ROWTYPE; existing_child mirv_inv.assets%ROWTYPE;
  host_created boolean:=false; nm text; kind_val text; ser text; inv text; acc text;
  asset_id uuid; obs_id uuid; created boolean; result jsonb:='[]'::jsonb;
  assigned_ids uuid[]:='{}'; comp_count integer:=0; comp record;
  cand_ids uuid[]; cand_count integer; conflict_state text; conflict_reason text;
 BEGIN
 IF p_actor_type IS NULL OR p_actor_type NOT IN ('user','system') OR p_org IS NULL THEN
  RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_actor_type='user' THEN
  IF p_actor IS NULL OR coalesce(mirv_dir.org_role(p_actor,p_org),'') NOT IN ('owner','admin','editor') THEN
   RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSIF p_actor IS NOT NULL THEN
  RAISE EXCEPTION 'invalid input' USING ERRCODE='22023';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM mirv.organizations WHERE id=p_org) THEN
  RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF EXISTS(SELECT 1 FROM mirv.organizations WHERE id=p_org AND archived_at IS NOT NULL) THEN
  RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 PERFORM pg_advisory_xact_lock(736420111);
 IF p_host_id IS NULL THEN
  IF p_host_fields IS NULL OR jsonb_typeof(p_host_fields)<>'object'
   OR EXISTS(SELECT 1 FROM jsonb_each(p_host_fields) e
    WHERE e.key NOT IN ('name','kind','inventory_number','serial_number','accounting','notes')
     OR jsonb_typeof(e.value) NOT IN ('string','null'))
  THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  nm:=btrim(coalesce(p_host_fields->>'name',''));
  kind_val:=coalesce(p_host_fields->>'kind','');
  IF length(nm) NOT BETWEEN 1 AND 255 OR kind_val NOT IN ('pc','server','network','peripheral') THEN
   RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  ser:=btrim(coalesce(p_host_fields->>'serial_number',''));
  inv:=btrim(coalesce(p_host_fields->>'inventory_number',''));
  acc:=coalesce(p_host_fields->>'accounting','unrecorded');
  IF length(ser)>128 OR length(inv)>128 OR acc NOT IN ('unrecorded','booked','written_off')
   OR length(coalesce(p_host_fields->>'notes',''))>4000
  THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  INSERT INTO mirv_inv.assets(org_id,name,kind,inventory_number,serial_number,allocation,condition,
   accounting,obsolescence,disposition,supplier,notes,origin,version,updated_at,created_at)
  VALUES(p_org,nm,kind_val,inv,ser,'service','unknown',acc,'unknown','retained','',
   coalesce(p_host_fields->>'notes',''),'primary_inventory',1,clock_timestamp(),clock_timestamp())
  RETURNING * INTO host;
  host_created:=true;
  PERFORM mirv_inv.record_primary_lifecycle(host.id,p_actor_type,p_actor,'create',
   jsonb_build_object('source','discovered_system','name',host.name,'kind',host.kind));
 ELSE
  SELECT * INTO host FROM mirv_inv.assets WHERE id=p_host_id AND org_id=p_org FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
  IF host.archived_at IS NOT NULL OR host.disposition<>'retained'
   OR host.kind NOT IN ('pc','server','network','peripheral')
  THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 END IF;
 IF p_components IS NOT NULL AND (jsonb_typeof(p_components)<>'array' OR jsonb_array_length(p_components)>512) THEN
  RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 FOR comp IN SELECT j FROM jsonb_array_elements(coalesce(p_components,'[]'::jsonb)) j LOOP
  IF jsonb_typeof(comp.j)<>'object'
   OR EXISTS(SELECT 1 FROM jsonb_each(comp.j) e
    WHERE e.key NOT IN ('observation_id','name','serial_number','inventory_number','component','no_reuse')
     OR (e.key='no_reuse' AND jsonb_typeof(e.value)<>'boolean')
     OR (e.key<>'no_reuse' AND jsonb_typeof(e.value) NOT IN ('string','null')))
  THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  nm:=btrim(coalesce(comp.j->>'name',''));
  ser:=btrim(coalesce(comp.j->>'serial_number',''));
  inv:=btrim(coalesce(comp.j->>'inventory_number',''));
  IF length(nm) NOT BETWEEN 1 AND 255 OR length(ser)>128 OR length(inv)>128 THEN
   RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  obs_id:=nullif(comp.j->>'observation_id','')::uuid;
  asset_id:=NULL; created:=false; conflict_state:=NULL; conflict_reason:=NULL; cand_ids:='{}'::uuid[]; cand_count:=0;
  SELECT coalesce(array_agg(DISTINCT c.id ORDER BY c.id),'{}'::uuid[]),count(DISTINCT c.id)
   INTO cand_ids,cand_count
   FROM (
    SELECT a.id,a.parent_id
    FROM mirv_inv.assets a
    WHERE a.org_id=p_org AND a.archived_at IS NULL AND a.disposition='retained' AND a.kind='component'
     AND (
      (ser<>'' AND mirv_agent.normalize_identifier('serial',a.serial_number)=mirv_agent.normalize_identifier('serial',ser))
      OR (ser='' AND inv<>'' AND NOT coalesce((comp.j->>'no_reuse')::boolean,false)
       AND mirv_agent.normalize_identifier('inventory_number',a.inventory_number)=mirv_agent.normalize_identifier('inventory_number',inv))
      OR (ser='' AND inv='' AND NOT coalesce((comp.j->>'no_reuse')::boolean,false)
       AND a.parent_id=host.id
       AND mirv_agent.normalize_text_key(a.name)=mirv_agent.normalize_text_key(nm)
       AND NOT (a.id=ANY(assigned_ids)))
      OR (obs_id IS NOT NULL AND NOT coalesce((comp.j->>'no_reuse')::boolean,false)
       AND EXISTS(SELECT 1 FROM mirv_agent.observation_assets m
       WHERE m.observation_id=obs_id AND m.org_id=p_org AND m.removed_at IS NULL AND m.asset_id=a.id))
     )
   ) c;
  IF cand_count=1 THEN
   SELECT * INTO existing_child FROM mirv_inv.assets WHERE id=cand_ids[1];
   IF existing_child.id=ANY(assigned_ids) THEN
    conflict_state:='ambiguous'; conflict_reason:='asset_already_matched_in_snapshot';
   ELSIF existing_child.parent_id IS NOT DISTINCT FROM host.id THEN
    asset_id:=existing_child.id; created:=false;
   ELSE
    conflict_state:='conflict';
    conflict_reason:=CASE WHEN existing_child.parent_id IS NULL
     THEN 'existing_standalone_component' ELSE 'existing_other_host_component' END;
   END IF;
  ELSIF cand_count>1 THEN
   conflict_state:='ambiguous'; conflict_reason:='multiple_component_candidates';
  END IF;
  IF asset_id IS NOT NULL THEN
   assigned_ids:=array_append(assigned_ids,asset_id);
  ELSIF conflict_state IS NOT NULL THEN
   result:=result||jsonb_build_array(jsonb_build_object('observation_id',obs_id,'asset_id',NULL,
    'created',false,'state',conflict_state,'reason',conflict_reason,
    'candidate_asset_ids',to_jsonb(cand_ids),'component',coalesce(comp.j->>'component','')));
   CONTINUE;
  ELSE
   INSERT INTO mirv_inv.assets(org_id,name,kind,parent_id,inventory_number,serial_number,allocation,
    condition,accounting,obsolescence,disposition,supplier,notes,origin,version,updated_at,created_at)
   VALUES(p_org,nm,'component',host.id,inv,ser,'service','unknown',host.accounting,'unknown',
    'retained','','','primary_inventory',1,clock_timestamp(),clock_timestamp())
   RETURNING id INTO asset_id;
   created:=true;
   assigned_ids:=array_append(assigned_ids,asset_id);
   PERFORM mirv_inv.record_primary_lifecycle(asset_id,p_actor_type,p_actor,'create',
    jsonb_build_object('parent_id',host.id,'parent_name',host.name,
     'component',coalesce(comp.j->>'component',''),'observation_id',obs_id));
   UPDATE mirv_inv.assets SET version=version+1,updated_at=clock_timestamp()
    WHERE id=host.id RETURNING * INTO host;
   PERFORM mirv_inv.record_primary_lifecycle(host.id,p_actor_type,p_actor,'component_added',
    jsonb_build_object('component_id',asset_id,'component_name',nm,
     'component',coalesce(comp.j->>'component',''),'observation_id',obs_id));
   comp_count:=comp_count+1;
  END IF;
  result:=result||jsonb_build_array(jsonb_build_object('observation_id',obs_id,
   'asset_id',asset_id,'created',created));
 END LOOP;
 RETURN jsonb_build_object('host_id',host.id,'host_version',host.version,
  'host_created',host_created,'components',result,'created_count',comp_count);
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.reconcile_system(p_org uuid,p_system uuid) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE sys mirv_agent.observations%ROWTYPE; host mirv_inv.assets%ROWTYPE; comp record; child record; grp record;
  asset mirv_inv.assets%ROWTYPE; incomplete boolean:=false; current_obs_ids uuid[]:='{}';
  used_assets uuid[]:='{}'; handled_obs uuid[]:='{}'; kept uuid[]:='{}';
  link_asset uuid; manual_choice boolean; valid_link boolean; obs_has_strong boolean;
  cand_ids uuid[]; cand_count integer; asset_ids uuid[]; obs_ids uuid[]; obs_count integer; asset_count integer; idx integer;
  key text; group_key text; sug_details jsonb; sug_id uuid; linked_obs uuid;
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
 incomplete:=mirv_agent.snapshot_incomplete(sys.last_snapshot_id);
 SELECT coalesce(array_agg(o.id ORDER BY o.identity_key,o.id),'{}'::uuid[]) INTO current_obs_ids
  FROM mirv_agent.observations o
  WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM sys.agent_id
   AND o.last_snapshot_id=sys.last_snapshot_id AND o.entity_kind='component';

 -- Phase A: confirmed/manual active links first, then other existing links.
 FOR comp IN
  SELECT o.*,m.asset_id AS active_asset_id,m.match_type AS active_match_type,m.evidence AS active_evidence
  FROM mirv_agent.observations o
  JOIN LATERAL (
   SELECT m.asset_id,m.match_type,m.evidence FROM mirv_agent.observation_assets m
   WHERE m.observation_id=o.id AND m.org_id=o.org_id AND m.removed_at IS NULL
   ORDER BY m.created_at DESC,m.id DESC LIMIT 1
  ) m ON true
  WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM sys.agent_id
   AND o.last_snapshot_id=sys.last_snapshot_id AND o.entity_kind='component'
  ORDER BY CASE WHEN m.match_type='manual' THEN 0 ELSE 1 END,o.identity_key,o.id LOOP
  manual_choice:=comp.active_match_type='manual'
   AND coalesce(comp.active_evidence->>'action','') IN ('link_existing','inventory_suggestion_confirm','stock_suggestion_confirm');
  link_asset:=comp.active_asset_id;
  SELECT * INTO asset FROM mirv_inv.assets WHERE id=link_asset AND org_id=p_org FOR UPDATE;
  valid_link:=FOUND AND NOT (asset.id=ANY(used_assets))
   AND mirv_agent.observation_asset_compatible(comp.id,asset.id);
  IF valid_link THEN
   IF manual_choice THEN
    used_assets:=array_append(used_assets,asset.id);
    handled_obs:=array_append(handled_obs,comp.id);
    IF asset.parent_id IS NOT DISTINCT FROM host.id THEN
     UPDATE mirv_agent.observations SET match_state='matched',
      manual_action=CASE WHEN manual_action IN ('linked','created') THEN manual_action ELSE 'linked' END,
      version=CASE WHEN match_state='matched' AND manual_action IN ('linked','created') THEN version ELSE version+1 END
      WHERE id=comp.id;
     UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
      WHERE org_id=p_org AND observation_id=comp.id AND status='suggested';
    ELSIF asset.parent_id IS NULL THEN
     UPDATE mirv_agent.observations SET match_state='matched',
      manual_action=CASE WHEN manual_action IN ('linked','created') THEN manual_action ELSE 'linked' END,
      version=CASE WHEN match_state='matched' AND manual_action IN ('linked','created') THEN version ELSE version+1 END
      WHERE id=comp.id;
     UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
      WHERE org_id=p_org AND observation_id=comp.id AND status='suggested';
     key:='install:'||comp.id::text||':'||asset.id::text||':'||host.id::text;
     sug_details:=mirv_agent.inventory_suggestion_details(comp.id,asset.id,NULL,host.id,'appeared_standalone_asset')
      ||jsonb_build_object('manual_choice',true);
     sug_id:=mirv_agent.ensure_inventory_suggestion(p_org,p_system,comp.id,'install_asset',
      asset.id,NULL,host.id,key,sug_details);
     IF sug_id IS NOT NULL THEN kept:=array_append(kept,sug_id); END IF;
    ELSE
     UPDATE mirv_agent.observations SET match_state='matched',
      manual_action=CASE WHEN manual_action IN ('linked','created') THEN manual_action ELSE 'linked' END,
      version=CASE WHEN match_state='matched' AND manual_action IN ('linked','created') THEN version ELSE version+1 END
      WHERE id=comp.id;
     UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
      WHERE org_id=p_org AND observation_id=comp.id AND status='suggested';
     key:='move:'||comp.id::text||':'||asset.id::text||':'||asset.parent_id::text||':'||host.id::text;
     sug_details:=mirv_agent.inventory_suggestion_details(comp.id,asset.id,asset.parent_id,host.id,'appeared_in_other_host')
      ||jsonb_build_object('manual_choice',true);
     sug_id:=mirv_agent.ensure_inventory_suggestion(p_org,p_system,comp.id,'move_component',
      asset.id,asset.parent_id,host.id,key,sug_details);
     IF sug_id IS NOT NULL THEN kept:=array_append(kept,sug_id); END IF;
    END IF;
   ELSE
    IF asset.parent_id IS NOT DISTINCT FROM host.id THEN
     used_assets:=array_append(used_assets,asset.id);
     handled_obs:=array_append(handled_obs,comp.id);
     UPDATE mirv_agent.observations SET match_state='matched',
      manual_action=CASE WHEN manual_action IN ('linked','created') THEN manual_action ELSE 'linked' END,
      version=CASE WHEN match_state='matched' AND manual_action IN ('linked','created') THEN version ELSE version+1 END
      WHERE id=comp.id;
     UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
      WHERE org_id=p_org AND observation_id=comp.id AND status='suggested';
    ELSE
     used_assets:=array_append(used_assets,asset.id);
     handled_obs:=array_append(handled_obs,comp.id);
     UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
      WHERE observation_id=comp.id AND removed_at IS NULL;
     UPDATE mirv_agent.observations SET match_state='conflict',manual_action='',
      version=CASE WHEN match_state='conflict' AND manual_action='' THEN version ELSE version+1 END WHERE id=comp.id;
     UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
      WHERE org_id=p_org AND observation_id=comp.id AND status='suggested';
     IF asset.parent_id IS NULL THEN
      key:='install:'||comp.id::text||':'||asset.id::text||':'||host.id::text;
      sug_details:=mirv_agent.inventory_suggestion_details(comp.id,asset.id,NULL,host.id,'appeared_standalone_asset');
      sug_id:=mirv_agent.ensure_inventory_suggestion(p_org,p_system,comp.id,'install_asset',
       asset.id,NULL,host.id,key,sug_details);
     ELSE
      key:='move:'||comp.id::text||':'||asset.id::text||':'||asset.parent_id::text||':'||host.id::text;
      sug_details:=mirv_agent.inventory_suggestion_details(comp.id,asset.id,asset.parent_id,host.id,'appeared_in_other_host');
      sug_id:=mirv_agent.ensure_inventory_suggestion(p_org,p_system,comp.id,'move_component',
       asset.id,asset.parent_id,host.id,key,sug_details);
     END IF;
     IF sug_id IS NOT NULL THEN kept:=array_append(kept,sug_id); END IF;
    END IF;
   END IF;
  ELSE
   IF manual_choice THEN
    UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
     WHERE observation_id=comp.id AND removed_at IS NULL;
    UPDATE mirv_agent.observations SET match_state='conflict',manual_action='',
     version=CASE WHEN match_state='conflict' AND manual_action='' THEN version ELSE version+1 END WHERE id=comp.id;
    UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
     WHERE org_id=p_org AND observation_id=comp.id AND status='suggested';
    handled_obs:=array_append(handled_obs,comp.id);
   ELSE
    UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
     WHERE observation_id=comp.id AND removed_at IS NULL;
    UPDATE mirv_agent.observations SET manual_action=CASE
      WHEN manual_action IN ('ignored','unlinked') THEN manual_action ELSE '' END WHERE id=comp.id;
   END IF;
  END IF;
 END LOOP;

 -- Phase A2: an explicit manual link that was later removed (for example the
 -- chosen asset was archived/deleted) is an explicit conflict unless the user
 -- explicitly ignored/unlinked the observation.
 FOR comp IN SELECT o.* FROM mirv_agent.observations o
  WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM sys.agent_id
   AND o.last_snapshot_id=sys.last_snapshot_id AND o.entity_kind='component'
   AND NOT o.id=ANY(handled_obs)
  ORDER BY o.identity_key,o.id LOOP
  IF comp.manual_action IN ('ignored','unlinked') THEN CONTINUE; END IF;
  IF EXISTS(SELECT 1 FROM mirv_agent.observation_assets m
   WHERE m.observation_id=comp.id AND m.org_id=p_org AND m.removed_at IS NULL) THEN CONTINUE; END IF;
  link_asset:=NULL;
  SELECT m.asset_id INTO link_asset FROM mirv_agent.observation_assets m
   WHERE m.observation_id=comp.id AND m.org_id=p_org AND m.match_type='manual'
    AND m.removed_at IS NOT NULL
    AND coalesce(m.evidence->>'action','') IN ('link_existing','inventory_suggestion_confirm','stock_suggestion_confirm')
   ORDER BY m.created_at DESC,m.id DESC LIMIT 1;
  IF FOUND THEN
   valid_link:=false;
   IF link_asset IS NOT NULL THEN
    SELECT * INTO asset FROM mirv_inv.assets WHERE id=link_asset AND org_id=p_org;
    valid_link:=FOUND AND mirv_agent.observation_asset_compatible(comp.id,asset.id);
   END IF;
   IF NOT valid_link THEN
    UPDATE mirv_agent.observations SET match_state='conflict',manual_action='',
     version=CASE WHEN match_state='conflict' AND manual_action='' THEN version ELSE version+1 END WHERE id=comp.id;
    UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
     WHERE org_id=p_org AND observation_id=comp.id AND status='suggested';
    handled_obs:=array_append(handled_obs,comp.id);
   END IF;
  END IF;
 END LOOP;

 -- Phase B: unique strong identifiers among remaining observations, one physical
 -- asset per current observation; already occupied assets conflict instead of reusing.
 FOR comp IN SELECT o.* FROM mirv_agent.observations o
  WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM sys.agent_id
   AND o.last_snapshot_id=sys.last_snapshot_id AND o.entity_kind='component'
   AND NOT o.id=ANY(handled_obs)
  ORDER BY o.identity_key,o.id LOOP
  obs_has_strong:=EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
   WHERE i.observation_id=comp.id AND i.org_id=p_org AND i.strength='strong' AND i.value_normalized<>'');
  IF NOT obs_has_strong THEN CONTINUE; END IF;
  SELECT coalesce(array_agg(DISTINCT a.id ORDER BY a.id),'{}'::uuid[]),
   count(DISTINCT a.id)
   INTO cand_ids,cand_count
   FROM mirv_inv.assets a
   WHERE a.org_id=p_org AND a.archived_at IS NULL AND a.disposition='retained' AND a.kind='component'
    AND EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
     WHERE i.observation_id=comp.id AND i.org_id=p_org AND i.strength='strong'
      AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,a.serial_number,a.inventory_number));
  IF comp.manual_action IN ('ignored','unlinked') THEN
   IF cand_count>0 THEN
    used_assets:=used_assets||(SELECT coalesce(array_agg(a.id ORDER BY a.id),'{}'::uuid[])
     FROM mirv_inv.assets a WHERE a.parent_id=host.id AND a.org_id=p_org AND a.archived_at IS NULL
      AND a.disposition='retained' AND a.kind='component' AND a.id=ANY(cand_ids));
   END IF;
   handled_obs:=array_append(handled_obs,comp.id);
   UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
    WHERE org_id=p_org AND observation_id=comp.id AND status='suggested';
   CONTINUE;
  END IF;
  IF cand_count=1 THEN
   SELECT * INTO asset FROM mirv_inv.assets WHERE id=cand_ids[1] FOR UPDATE;
   IF asset.id=ANY(used_assets) OR NOT mirv_agent.observation_asset_compatible(comp.id,asset.id) THEN
    UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
     WHERE observation_id=comp.id AND removed_at IS NULL;
    UPDATE mirv_agent.observations SET match_state='conflict',manual_action='',
     version=CASE WHEN match_state='conflict' AND manual_action='' THEN version ELSE version+1 END WHERE id=comp.id;
    UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
     WHERE org_id=p_org AND observation_id=comp.id AND status='suggested';
    handled_obs:=array_append(handled_obs,comp.id);
   ELSE
    used_assets:=array_append(used_assets,asset.id);
    handled_obs:=array_append(handled_obs,comp.id);
    IF asset.parent_id IS NOT DISTINCT FROM host.id THEN
     UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
      WHERE observation_id=comp.id AND removed_at IS NULL;
     INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence)
     VALUES(p_org,comp.id,asset.id,'auto_strong',jsonb_build_object('reason','reconciled_existing_component'));
     UPDATE mirv_agent.observations SET match_state='matched',
      manual_action=CASE WHEN manual_action IN ('linked','created') THEN manual_action ELSE 'linked' END,
      version=CASE WHEN match_state='matched' AND manual_action IN ('linked','created') THEN version ELSE version+1 END
      WHERE id=comp.id;
     UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
      WHERE org_id=p_org AND observation_id=comp.id AND status='suggested';
    ELSE
     UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
      WHERE observation_id=comp.id AND removed_at IS NULL;
     UPDATE mirv_agent.observations SET match_state='conflict',manual_action='',
      version=CASE WHEN match_state='conflict' AND manual_action='' THEN version ELSE version+1 END WHERE id=comp.id;
     UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
      WHERE org_id=p_org AND observation_id=comp.id AND status='suggested';
     IF asset.parent_id IS NULL THEN
      key:='install:'||comp.id::text||':'||asset.id::text||':'||host.id::text;
      sug_details:=mirv_agent.inventory_suggestion_details(comp.id,asset.id,NULL,host.id,'appeared_standalone_asset');
      sug_id:=mirv_agent.ensure_inventory_suggestion(p_org,p_system,comp.id,'install_asset',
       asset.id,NULL,host.id,key,sug_details);
     ELSE
      key:='move:'||comp.id::text||':'||asset.id::text||':'||asset.parent_id::text||':'||host.id::text;
      sug_details:=mirv_agent.inventory_suggestion_details(comp.id,asset.id,asset.parent_id,host.id,'appeared_in_other_host');
      sug_id:=mirv_agent.ensure_inventory_suggestion(p_org,p_system,comp.id,'move_component',
       asset.id,asset.parent_id,host.id,key,sug_details);
     END IF;
     IF sug_id IS NOT NULL THEN kept:=array_append(kept,sug_id); END IF;
    END IF;
   END IF;
  ELSIF cand_count>1 THEN
   UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
    WHERE observation_id=comp.id AND removed_at IS NULL;
   UPDATE mirv_agent.observations SET match_state='ambiguous',manual_action='',
    version=CASE WHEN match_state='ambiguous' AND manual_action='' THEN version ELSE version+1 END WHERE id=comp.id;
   UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
    WHERE org_id=p_org AND observation_id=comp.id AND status='suggested';
   handled_obs:=array_append(handled_obs,comp.id);
  END IF;
 END LOOP;

 -- Phase C: remaining observations without strong IDs vs remaining children of
 -- this PC only, grouped by normalized primary payload name/locator.
 FOR grp IN
  SELECT DISTINCT u.key FROM (
   SELECT mirv_agent.component_payload_key(o.id) AS key
   FROM mirv_agent.observations o
   WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM sys.agent_id
    AND o.last_snapshot_id=sys.last_snapshot_id AND o.entity_kind='component'
    AND NOT o.id=ANY(handled_obs)
    AND NOT EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
     WHERE i.observation_id=o.id AND i.org_id=p_org AND i.strength='strong' AND i.value_normalized<>'')
   UNION
   SELECT mirv_agent.normalize_text_key(a.name) AS key
   FROM mirv_inv.assets a
   WHERE a.org_id=p_org AND a.parent_id=host.id AND a.archived_at IS NULL
    AND a.disposition='retained' AND a.kind='component' AND NOT a.id=ANY(used_assets)
  ) u WHERE u.key IS NOT NULL AND u.key<>'' ORDER BY u.key LOOP
  group_key:=grp.key;
  SELECT coalesce(array_agg(o.id ORDER BY o.identity_key,o.id),'{}'::uuid[]) INTO obs_ids
   FROM mirv_agent.observations o
   WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM sys.agent_id
    AND o.last_snapshot_id=sys.last_snapshot_id AND o.entity_kind='component'
    AND NOT o.id=ANY(handled_obs)
    AND NOT EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
     WHERE i.observation_id=o.id AND i.org_id=p_org AND i.strength='strong' AND i.value_normalized<>'')
    AND mirv_agent.component_payload_key(o.id)=group_key;
  SELECT coalesce(array_agg(a.id ORDER BY a.id),'{}'::uuid[]) INTO asset_ids
   FROM mirv_inv.assets a
   WHERE a.org_id=p_org AND a.parent_id=host.id AND a.archived_at IS NULL
    AND a.disposition='retained' AND a.kind='component' AND NOT a.id=ANY(used_assets)
    AND mirv_agent.normalize_text_key(a.name)=group_key;
  obs_count:=coalesce(cardinality(obs_ids),0);
  asset_count:=coalesce(cardinality(asset_ids),0);
  IF obs_count=0 OR asset_count=0 THEN CONTINUE; END IF;
  IF obs_count=asset_count THEN
   IF asset_count=1 THEN
    used_assets:=array_append(used_assets,asset_ids[1]);
    handled_obs:=array_append(handled_obs,obs_ids[1]);
    IF (SELECT manual_action FROM mirv_agent.observations WHERE id=obs_ids[1]) NOT IN ('ignored','unlinked') THEN
     UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
      WHERE observation_id=obs_ids[1] AND removed_at IS NULL;
     INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence)
     VALUES(p_org,obs_ids[1],asset_ids[1],'auto_strong',jsonb_build_object('reason','reconciled_unique_component'));
     UPDATE mirv_agent.observations SET match_state='matched',
      manual_action=CASE WHEN manual_action IN ('linked','created') THEN manual_action ELSE 'linked' END,
      version=CASE WHEN match_state='matched' AND manual_action IN ('linked','created') THEN version ELSE version+1 END
      WHERE id=obs_ids[1];
     UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
      WHERE org_id=p_org AND observation_id=obs_ids[1] AND status='suggested';
    END IF;
   ELSE
    used_assets:=used_assets||asset_ids;
    handled_obs:=handled_obs||obs_ids;
    FOR idx IN 1..obs_count LOOP
     IF (SELECT manual_action FROM mirv_agent.observations WHERE id=obs_ids[idx]) NOT IN ('ignored','unlinked') THEN
      UPDATE mirv_agent.observations SET match_state='ambiguous',manual_action='',
       version=CASE WHEN match_state='ambiguous' AND manual_action='' THEN version ELSE version+1 END
       WHERE id=obs_ids[idx];
      UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
       WHERE org_id=p_org AND observation_id=obs_ids[idx] AND status='suggested';
     END IF;
    END LOOP;
   END IF;
  ELSIF obs_count>asset_count THEN
   used_assets:=used_assets||asset_ids;
   FOR idx IN 1..asset_count LOOP
    handled_obs:=array_append(handled_obs,obs_ids[idx]);
    IF (SELECT manual_action FROM mirv_agent.observations WHERE id=obs_ids[idx]) NOT IN ('ignored','unlinked') THEN
     UPDATE mirv_agent.observations SET match_state='ambiguous',manual_action='',
      version=CASE WHEN match_state='ambiguous' AND manual_action='' THEN version ELSE version+1 END
      WHERE id=obs_ids[idx];
     UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
      WHERE org_id=p_org AND observation_id=obs_ids[idx] AND status='suggested';
    END IF;
   END LOOP;
  ELSE
   FOR idx IN 1..obs_count LOOP
    used_assets:=array_append(used_assets,asset_ids[idx]);
    handled_obs:=array_append(handled_obs,obs_ids[idx]);
    IF (SELECT manual_action FROM mirv_agent.observations WHERE id=obs_ids[idx]) NOT IN ('ignored','unlinked') THEN
     UPDATE mirv_agent.observations SET match_state='ambiguous',manual_action='',
      version=CASE WHEN match_state='ambiguous' AND manual_action='' THEN version ELSE version+1 END
      WHERE id=obs_ids[idx];
     UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
      WHERE org_id=p_org AND observation_id=obs_ids[idx] AND status='suggested';
    END IF;
   END LOOP;
  END IF;
 END LOOP;

 -- Remaining observations are genuine surpluses (or strong IDs without a card).
 FOR comp IN SELECT o.* FROM mirv_agent.observations o
  WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM sys.agent_id
   AND o.last_snapshot_id=sys.last_snapshot_id AND o.entity_kind='component'
   AND NOT o.id=ANY(handled_obs)
  ORDER BY o.identity_key,o.id LOOP
  IF comp.manual_action IN ('ignored','unlinked') THEN
   UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
    WHERE org_id=p_org AND observation_id=comp.id AND status='suggested';
   CONTINUE;
  END IF;
  UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
   WHERE observation_id=comp.id AND removed_at IS NULL;
  UPDATE mirv_agent.observations SET match_state='unmatched',manual_action='',
   version=CASE WHEN match_state='unmatched' AND manual_action='' THEN version ELSE version+1 END WHERE id=comp.id;
  IF EXISTS(SELECT 1 FROM mirv_agent.stock_suggestions g
   WHERE g.org_id=p_org AND g.observation_id=comp.id AND g.status='suggested'
    AND g.candidate_stock_item_id IS NOT NULL) THEN
   -- existing reasoned stock issue+install suggestion stays responsible for this observation
   NULL;
  ELSE
   key:='accept:'||comp.id::text||':'||host.id::text;
   sug_details:=mirv_agent.inventory_suggestion_details(comp.id,NULL,NULL,host.id,'appeared_unaccounted_component')
    ||jsonb_build_object('group_key',mirv_agent.component_payload_key(comp.id));
   sug_id:=mirv_agent.ensure_inventory_suggestion(p_org,p_system,comp.id,'accept_component',
    NULL,NULL,host.id,key,sug_details);
   IF sug_id IS NOT NULL THEN kept:=array_append(kept,sug_id); END IF;
  END IF;
 END LOOP;

 -- Missing children: only proved on complete snapshots and only after all
 -- used/occupied assets and ignored/unlinked observed presence are accounted.
 IF NOT incomplete THEN
  FOR child IN SELECT a.* FROM mirv_inv.assets a
   WHERE a.org_id=p_org AND a.parent_id=host.id AND a.archived_at IS NULL
    AND a.disposition='retained' AND a.kind='component' ORDER BY a.id LOOP
   IF child.id=ANY(used_assets) THEN CONTINUE; END IF;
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
   IF linked_obs IS NULL THEN
    SELECT o.id INTO linked_obs FROM mirv_agent.observations o
     WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM sys.agent_id AND o.entity_kind='component'
      AND mirv_agent.component_payload_key(o.id)=mirv_agent.normalize_text_key(child.name)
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
 END IF;

 IF NOT incomplete THEN
  UPDATE mirv_agent.inventory_suggestions SET details=details||jsonb_build_object('basis_absent',true),
   updated_at=clock_timestamp()
   WHERE org_id=p_org AND system_observation_id=p_system AND status IN ('confirmed','rejected')
    AND NOT (id=ANY(kept)) AND coalesce((details->>'basis_absent')::boolean,false)=false;
  UPDATE mirv_agent.inventory_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp(),
   details=details||jsonb_build_object('stale_reason','basis_removed')
   WHERE org_id=p_org AND system_observation_id=p_system AND status='suggested'
    AND NOT (id=ANY(kept));
 ELSE
  UPDATE mirv_agent.inventory_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp(),
   details=details||jsonb_build_object('stale_reason','basis_removed')
   WHERE org_id=p_org AND system_observation_id=p_system AND status='suggested'
    AND NOT (id=ANY(kept))
    AND ((component_observation_id IS NOT NULL AND component_observation_id=ANY(current_obs_ids))
     OR (asset_id IS NOT NULL AND asset_id=ANY(used_assets)));
 END IF;
 UPDATE mirv_agent.inventory_suggestions rm SET status='stale',version=rm.version+1,updated_at=clock_timestamp(),
  details=rm.details||jsonb_build_object('stale_reason','move_proposed')
  WHERE rm.org_id=p_org AND rm.status='suggested' AND rm.operation='remove_component'
   AND EXISTS(SELECT 1 FROM mirv_agent.inventory_suggestions mv
    WHERE mv.org_id=p_org AND mv.status='suggested' AND mv.operation='move_component'
     AND mv.asset_id=rm.asset_id AND mv.source_host_id=rm.source_host_id);
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.inventory_suggestion_resolve(p_token bytea,p_id uuid,p_action text,p_key text,p_version integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; g mirv_agent.inventory_suggestions%ROWTYPE; role_name text; fp bytea;
  prior mirv_agent.agent_requests%ROWTYPE; result jsonb; sys mirv_agent.observations%ROWTYPE;
  comp mirv_agent.observations%ROWTYPE; asset mirv_inv.assets%ROWTYPE; source_host mirv_inv.assets%ROWTYPE;
  target_host mirv_inv.assets%ROWTYPE; system_host_id uuid; expected_host uuid; valid boolean:=true;
  stale_reason text:=''; inv_result jsonb; resolved_asset uuid; cand_ids uuid[]; comp_id uuid; affected uuid[];
  sig text; payload jsonb; item jsonb; comp_has_strong boolean; group_key text; group_obs_count integer; group_asset_count integer;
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
 IF valid AND g.operation='remove_component' AND mirv_agent.snapshot_incomplete(sys.last_snapshot_id) THEN
  result:=jsonb_build_object('id',g.id,'org_id',g.org_id,'operation',g.operation,'status','incomplete_snapshot',
   'version',g.version,'stale_reason','incomplete_snapshot','resolved_by',NULL,'resolved_at',NULL);
  INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
  VALUES('user',actor,g.org_id,'agent.inventory_suggestion.resolve',p_key,fp,result);
  RETURN result;
 END IF;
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
      AND (EXISTS(SELECT 1 FROM mirv_agent.observation_assets m WHERE m.observation_id=o.id
           AND m.org_id=g.org_id AND m.removed_at IS NULL AND m.asset_id=asset.id)
       OR EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id
           AND i.org_id=g.org_id AND i.strength='strong'
           AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,asset.serial_number,asset.inventory_number))))
    THEN valid:=false; stale_reason:='component_now_observed';
    ELSE
     SELECT count(*) INTO group_obs_count FROM mirv_agent.observations o
      WHERE o.org_id=g.org_id AND o.agent_id IS NOT DISTINCT FROM sys.agent_id
       AND o.last_snapshot_id=sys.last_snapshot_id AND o.entity_kind='component'
       AND mirv_agent.component_payload_key(o.id)=mirv_agent.normalize_text_key(asset.name);
     SELECT count(*) INTO group_asset_count FROM mirv_inv.assets a
      WHERE a.org_id=g.org_id AND a.parent_id=g.source_host_id AND a.archived_at IS NULL
       AND a.disposition='retained' AND a.kind='component'
       AND mirv_agent.normalize_text_key(a.name)=mirv_agent.normalize_text_key(asset.name);
     IF group_asset_count<=group_obs_count THEN
      valid:=false; stale_reason:='component_now_observed';
     ELSE
      inv_result:=mirv_inv.lifecycle(p_token,g.org_id,asset.id,asset.version,p_key,'move',
       jsonb_build_object('source_version',source_host.version,'allocation','warehouse'));
      resolved_asset:=asset.id;
     END IF;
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
       comp_has_strong:=EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
        WHERE i.observation_id=comp.id AND i.org_id=g.org_id AND i.strength='strong' AND i.value_normalized<>'');
       IF NOT comp_has_strong THEN
        group_key:=mirv_agent.component_payload_key(comp.id);
        SELECT count(*) INTO group_obs_count FROM mirv_agent.observations o
         WHERE o.org_id=g.org_id AND o.agent_id IS NOT DISTINCT FROM sys.agent_id
          AND o.last_snapshot_id=sys.last_snapshot_id AND o.entity_kind='component'
          AND mirv_agent.component_payload_key(o.id)=group_key;
        SELECT count(*) INTO group_asset_count FROM mirv_inv.assets a
         WHERE a.org_id=g.org_id AND a.parent_id=target_host.id AND a.archived_at IS NULL
          AND a.disposition='retained' AND a.kind='component'
          AND mirv_agent.normalize_text_key(a.name)=group_key;
        IF group_asset_count>=group_obs_count THEN
         valid:=false; stale_reason:='existing_component_changed';
        END IF;
       END IF;
       IF valid THEN
        payload:=mirv_agent.primary_component_payload(comp.id)||jsonb_build_object('no_reuse',true);
        inv_result:=mirv_inv.primary_inventory('user',actor,g.org_id,target_host.id,'{}'::jsonb,
         jsonb_build_array(payload));
        item:=inv_result->'components'->0;
        IF item IS NULL OR item->>'asset_id' IS NULL OR NOT coalesce((item->>'created')::boolean,false) THEN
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

REVOKE ALL ON FUNCTION mirv_agent.snapshot_incomplete(uuid),mirv_agent.component_payload_key(uuid),
 mirv_agent.observation_asset_compatible(uuid,uuid) FROM PUBLIC,mirv_runtime;
