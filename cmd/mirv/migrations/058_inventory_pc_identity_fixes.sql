-- TMS #380 / 0.5.5 review fixes: final PCI BDF selection in the agent collector
-- is paired with stricter peripheral identity rules here. Published migrations
-- 056 and 057 are intentionally not edited.

CREATE OR REPLACE FUNCTION mirv_agent.peripheral_strong_match(p_org uuid,p_obs uuid,p_asset uuid)
 RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT EXISTS(
  SELECT 1
  FROM mirv_agent.observations o
  JOIN mirv_agent.observation_identifiers i ON i.observation_id=o.id AND i.org_id=o.org_id
   AND i.strength='strong' AND i.kind IN ('serial','inventory_number') AND i.value_normalized<>''
  JOIN mirv_inv.assets a ON a.id=p_asset AND a.org_id=o.org_id
  WHERE o.id=p_obs AND o.org_id=p_org AND o.entity_kind='component'
   AND (
    mirv_agent.asset_identifier_match(i.kind,i.value_normalized,a.serial_number,a.inventory_number)
    OR EXISTS(
     SELECT 1
     FROM mirv_agent.observation_assets m
     JOIN mirv_agent.observations lo ON lo.id=m.observation_id AND lo.org_id=m.org_id
     JOIN mirv_agent.observation_identifiers li ON li.observation_id=lo.id AND li.org_id=lo.org_id
      AND li.kind=i.kind AND li.value_normalized=i.value_normalized AND li.strength='strong'
     WHERE m.org_id=a.org_id AND m.asset_id=a.id AND m.removed_at IS NULL
      AND lo.id<>o.id AND lo.entity_kind='component'
      AND mirv_agent.observation_component_class(lo.facts)='peripheral')
   )
 )
$$;

CREATE OR REPLACE FUNCTION mirv_agent.peripheral_asset_has_strong(p_org uuid,p_asset uuid)
 RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT EXISTS(
  SELECT 1 FROM mirv_inv.assets a
  WHERE a.id=p_asset AND a.org_id=p_org
   AND (mirv_agent.normalize_identifier('serial',a.serial_number)<>''
    OR mirv_agent.normalize_identifier('inventory_number',a.inventory_number)<>''
    OR EXISTS(
     SELECT 1
     FROM mirv_agent.observation_assets m
     JOIN mirv_agent.observations o ON o.id=m.observation_id AND o.org_id=m.org_id
     JOIN mirv_agent.observation_identifiers i ON i.observation_id=o.id AND i.org_id=o.org_id
      AND i.strength='strong' AND i.value_normalized<>''
     WHERE m.org_id=a.org_id AND m.asset_id=a.id AND m.removed_at IS NULL
      AND o.entity_kind='component' AND mirv_agent.observation_component_class(o.facts)='peripheral'))
 )
$$;

CREATE OR REPLACE FUNCTION mirv_agent.peripheral_candidates(p_org uuid,p_obs uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 WITH obs AS (
  SELECT o.id,o.facts
  FROM mirv_agent.observations o
  WHERE o.id=p_obs AND o.org_id=p_org AND o.entity_kind='component'
   AND mirv_agent.observation_component_class(o.facts)='peripheral'
 ), has_strong AS (
  SELECT EXISTS(
   SELECT 1 FROM mirv_agent.observation_identifiers i JOIN obs ON obs.id=i.observation_id
   WHERE i.org_id=p_org AND i.strength='strong' AND i.value_normalized<>''
  ) AS value
 ), names AS (
  SELECT DISTINCT mirv_agent.normalize_text_key(v) AS name_key,
   mirv_agent.observation_manufacturer(obs.facts) AS mfr_key
  FROM obs, unnest(ARRAY[obs.facts->>'model',obs.facts->>'name',obs.facts->>'product']) v
  WHERE mirv_agent.normalize_text_key(v)<>''
 )
 SELECT coalesce(jsonb_agg(jsonb_build_object(
  'asset_id',a.id,'name',a.name,'inventory_number',a.inventory_number,
  'serial_number',a.serial_number,'manufacturer',a.manufacturer,'accounting',a.accounting,
  'kind',a.kind,'component_type',a.component_type,'archived_at',a.archived_at,'version',a.version,
  'reason',CASE WHEN mirv_agent.peripheral_strong_match(p_org,p_obs,a.id) THEN 'strong' ELSE 'name' END)
  ORDER BY a.name,a.id),'[]'::jsonb)
 FROM mirv_inv.assets a CROSS JOIN obs CROSS JOIN has_strong hs
 WHERE a.org_id=p_org AND a.archived_at IS NULL AND a.disposition='retained'
  AND (a.kind='peripheral' OR (a.kind='component' AND a.component_type IN ('monitor','peripheral')))
  AND mirv_agent.peripheral_compatible(p_org,p_obs,a.id)
  AND (
   mirv_agent.peripheral_strong_match(p_org,p_obs,a.id)
   OR (
    NOT hs.value
    AND NOT mirv_agent.peripheral_asset_has_strong(p_org,a.id)
    AND EXISTS(
     SELECT 1 FROM names n
     WHERE n.name_key<>'' AND n.name_key=mirv_agent.normalize_text_key(a.name)
      AND (n.mfr_key='' OR mirv_agent.normalize_manufacturer(a.manufacturer)=''
       OR n.mfr_key=mirv_agent.normalize_manufacturer(a.manufacturer))
    )
   )
  )
$$;

CREATE OR REPLACE FUNCTION mirv_agent.peripheral_link_issue(p_obs uuid,p_asset uuid)
 RETURNS text LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE o mirv_agent.observations%ROWTYPE; a mirv_inv.assets%ROWTYPE;
  expected text; target text; obs_strong boolean;
 BEGIN
 SELECT * INTO o FROM mirv_agent.observations WHERE id=p_obs AND entity_kind='component';
 IF NOT FOUND OR mirv_agent.observation_component_class(o.facts)<>'peripheral' THEN RETURN ''; END IF;
 SELECT * INTO a FROM mirv_inv.assets WHERE id=p_asset;
 IF NOT FOUND OR a.org_id IS NULL OR a.org_id<>o.org_id THEN RETURN 'organization_or_target_missing'; END IF;
 IF NOT (a.kind='peripheral' OR (a.kind='component' AND a.component_type IN ('monitor','peripheral'))) THEN
  RETURN 'invalid_target_type'; END IF;
 IF a.archived_at IS NOT NULL OR a.disposition<>'retained' THEN RETURN ''; END IF;
 IF a.serial_conflict OR a.inventory_conflict THEN RETURN 'target_identifier_conflict'; END IF;
 expected:=mirv_agent.peripheral_kind(o.facts);
 target:=mirv_agent.peripheral_asset_kind(a.id);
 IF NOT mirv_agent.peripheral_type_compatible(expected,target) THEN RETURN 'type_incompatible'; END IF;
 IF mirv_agent.observation_manufacturer(o.facts)<>'' AND mirv_agent.normalize_manufacturer(a.manufacturer)<>''
  AND mirv_agent.observation_manufacturer(o.facts)<>mirv_agent.normalize_manufacturer(a.manufacturer)
 THEN RETURN 'manufacturer_incompatible'; END IF;
 IF mirv_agent.peripheral_strong_conflict(o.org_id,o.id,a.id) THEN RETURN 'strong_identifier_conflict'; END IF;
 obs_strong:=EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
  WHERE i.observation_id=o.id AND i.org_id=o.org_id AND i.strength='strong' AND i.value_normalized<>'');
 IF NOT mirv_agent.peripheral_strong_match(o.org_id,o.id,a.id) THEN
  RETURN CASE WHEN obs_strong THEN 'strong_identifier_unverified' ELSE 'weak_identity_unverified' END;
 END IF;
 RETURN '';
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.discovered_adoption_preview(p_token bytea,p_id uuid,p_asset uuid)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; o mirv_agent.observations%ROWTYPE; summary jsonb; linked_asset jsonb; suggested jsonb;
  components jsonb; peripherals jsonb; warnings jsonb:='[]'::jsonb; has_strong boolean:=false;
  linked_id uuid; asset_exists boolean:=false; can_create boolean:=false;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR p_id IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO o FROM mirv_agent.observations WHERE id=p_id;
 IF NOT FOUND OR mirv_dir.org_role(actor,o.org_id) IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF o.entity_kind<>'system' THEN RAISE EXCEPTION 'invalid observation kind' USING ERRCODE='M0014'; END IF;
 summary:=mirv_agent.strong_match_summary(o.org_id,o.id);
 linked_id:=NULL;
 SELECT m.asset_id INTO linked_id FROM mirv_agent.observation_assets m
  WHERE m.observation_id=o.id AND m.org_id=o.org_id AND m.removed_at IS NULL
  ORDER BY m.created_at DESC,m.id DESC LIMIT 1;
 linked_asset:=(SELECT jsonb_build_object('id',a.id,'name',a.name,'inventory_number',a.inventory_number,
   'serial_number',a.serial_number,'accounting',a.accounting,'kind',a.kind,'version',a.version,
   'manufacturer',a.manufacturer)
  FROM mirv_inv.assets a WHERE a.id=linked_id AND a.org_id=o.org_id AND a.archived_at IS NULL AND a.disposition='retained');
 IF p_asset IS NOT NULL THEN
  SELECT EXISTS(SELECT 1 FROM mirv_inv.assets a WHERE a.id=p_asset AND a.org_id=o.org_id
    AND a.archived_at IS NULL AND a.disposition='retained' AND a.kind IN ('pc','server')
    AND mirv_agent.asset_observation_compatible(o.id,p_asset,false)) INTO asset_exists;
  IF asset_exists AND summary->>'state' IN ('ambiguous','conflict') THEN
   asset_exists:=false;
  ELSIF asset_exists AND summary->>'state'='matched' AND NOT EXISTS(
   SELECT 1 FROM jsonb_array_elements_text(coalesce(summary->'asset_ids','[]'::jsonb)) sid WHERE sid=p_asset::text) THEN
   asset_exists:=false;
  END IF;
 END IF;
 has_strong:=EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
  WHERE i.observation_id=o.id AND i.org_id=o.org_id AND i.strength='strong'
   AND i.kind IN ('serial','uuid') AND i.value_normalized<>'');
 suggested:=jsonb_build_object(
  'name',coalesce(nullif(btrim(coalesce(o.facts->>'hostname','')),''),nullif(btrim(coalesce(o.facts->>'name','')),''),''),
  'kind',CASE WHEN lower(coalesce(o.facts->>'os','')) LIKE '%server%' THEN 'server' ELSE 'pc' END,
  'manufacturer',coalesce(o.facts->>'manufacturer',o.facts->>'vendor',''),
  'serial_number',coalesce(
   (SELECT min(i.value_normalized) FROM mirv_agent.observation_identifiers i
    WHERE i.observation_id=o.id AND i.org_id=o.org_id AND i.strength='strong' AND i.kind='serial'),
   (SELECT min(i.value_normalized) FROM mirv_agent.observation_identifiers i
    WHERE i.observation_id=o.id AND i.org_id=o.org_id AND i.strength='strong' AND i.kind='uuid'),''),
  'inventory_number','','accounting','unrecorded','notes','',
  'department_id',NULL,'location_id',NULL,'user_id',NULL,'responsible_id',NULL);
 components:=(
  SELECT coalesce(jsonb_agg(jsonb_build_object(
   'observation_id',c.id,'component',c.facts->>'component','facts',c.facts,
   'name',pl->>'name','component_type',pl->>'component_type','manufacturer',pl->>'manufacturer',
   'serial_number',pl->>'serial_number','inventory_number',pl->>'inventory_number',
   'identifiers',(SELECT coalesce(jsonb_agg(jsonb_build_object('kind',i.kind,'value',i.value_normalized,'strength',i.strength) ORDER BY i.kind,i.value_normalized),'[]'::jsonb)
     FROM mirv_agent.observation_identifiers i WHERE i.observation_id=c.id),
   'preview',mirv_agent.component_adopt_preview(o.org_id,p_asset,c.id)
  ) ORDER BY c.facts->>'component',pl->>'name',c.id),'[]'::jsonb)
  FROM mirv_agent.observations c
  CROSS JOIN LATERAL (SELECT mirv_agent.primary_component_payload(c.id) AS pl) p
  WHERE c.org_id=o.org_id AND c.agent_id IS NOT DISTINCT FROM o.agent_id
   AND c.last_snapshot_id=o.last_snapshot_id AND c.entity_kind='component'
   AND mirv_agent.observation_component_class(c.facts)='internal'
   AND c.manual_action NOT IN ('ignored','unlinked'));
 peripherals:=(
  SELECT coalesce(jsonb_agg(jsonb_build_object(
   'observation_id',c.id,'peripheral_kind',pf->>'peripheral_kind','name',pf->>'name',
   'manufacturer',pf->>'manufacturer','serial_number',pf->>'serial_number',
   'model',coalesce(c.facts->>'model',c.facts->>'name',''),'facts',c.facts,
   'candidates',pc.candidates,
   'action',CASE
     WHEN (SELECT count(*) FROM jsonb_array_elements(pc.candidates) e WHERE e->>'reason'='strong') > 1 THEN 'ambiguous'
     WHEN (SELECT count(*) FROM jsonb_array_elements(pc.candidates) e WHERE e->>'reason'='strong') = 1 THEN 'reuse'
     WHEN jsonb_array_length(pc.candidates) > 0 THEN 'ambiguous'
     ELSE 'create' END
  ) ORDER BY pf->>'peripheral_kind',pf->>'name',c.id),'[]'::jsonb)
  FROM mirv_agent.observations c
  CROSS JOIN LATERAL (SELECT mirv_agent.peripheral_asset_fields(c.id) AS pf) f
  CROSS JOIN LATERAL (SELECT mirv_agent.peripheral_candidates(o.org_id,c.id) AS candidates) pc
  WHERE c.org_id=o.org_id AND c.agent_id IS NOT DISTINCT FROM o.agent_id
   AND c.last_snapshot_id=o.last_snapshot_id AND c.entity_kind='component'
   AND mirv_agent.observation_component_class(c.facts)='peripheral');
 IF NOT has_strong THEN warnings:=warnings||jsonb_build_array('weak_identity'); END IF;
 IF summary->>'state'='matched' THEN warnings:=warnings||jsonb_build_array('strong_match'); END IF;
 IF summary->>'state' IN ('ambiguous','conflict') THEN warnings:=warnings||jsonb_build_array('strong_conflict'); END IF;
 IF linked_asset IS NOT NULL THEN warnings:=warnings||jsonb_build_array('already_linked'); END IF;
 IF p_asset IS NOT NULL AND NOT asset_exists THEN warnings:=warnings||jsonb_build_array('invalid_target'); END IF;
 IF p_asset IS NULL THEN
  can_create:=summary->>'state'='unmatched' AND o.primary_adopted_at IS NULL AND linked_asset IS NULL;
 ELSE
  can_create:=asset_exists;
 END IF;
 RETURN jsonb_build_object(
  'observation_id',o.id,'org_id',o.org_id,'version',o.version,
  'suggested',suggested,'strong_state',summary->>'state','strong_identifiers',summary->'asset_ids',
  'has_strong_id',has_strong,'can_create',can_create,'warnings',warnings,
  'linked_asset',linked_asset,'candidates',mirv_agent.system_asset_candidates(o.org_id,o.id),
  'components',components,'peripherals',peripherals);
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.discovered_adopt(p_token bytea,p_id uuid,p_asset_id uuid,p_fields jsonb,p_peripherals jsonb,p_key text,p_version integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; role_name text; o mirv_agent.observations%ROWTYPE; prior mirv_agent.agent_requests%ROWTYPE;
  fp bytea; summary jsonb; host_fields jsonb; comps jsonb; inv_result jsonb:= '{}'::jsonb;
  host_asset uuid; host_row mirv_inv.assets%ROWTYPE; target_asset mirv_inv.assets%ROWTYPE;
  name_val text; kind_val text; inv_val text; acc_val text; notes_val text;
  dept_id uuid; loc_id uuid; usr_id uuid; resp_id uuid;
  item jsonb; obs_id uuid; c mirv_agent.observations%ROWTYPE; periph_asset mirv_inv.assets%ROWTYPE;
  pf jsonb; cands jsonb; target_periph uuid; fields_json jsonb; created jsonb; linked jsonb;
  host_version integer; periph_version integer; periph_results jsonb:='[]'::jsonb;
  status text; match_reason text; periph_id uuid; inv_no text; idx integer:=0;
  create_new boolean:=false; result jsonb; key_piece text;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
  OR p_version IS NULL OR p_version NOT BETWEEN 1 AND 2147483646
  OR p_fields IS NULL OR jsonb_typeof(p_fields)<>'object'
  OR p_peripherals IS NULL OR jsonb_typeof(p_peripherals)<>'array' OR jsonb_array_length(p_peripherals)>256
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO o FROM mirv_agent.observations WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,o.org_id);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF EXISTS(SELECT 1 FROM mirv.organizations WHERE id=o.org_id AND archived_at IS NOT NULL) THEN
  RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 IF o.entity_kind<>'system' THEN RAISE EXCEPTION 'invalid observation kind' USING ERRCODE='M0014'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.discovered.adopt',p_id,p_asset_id,p_fields,p_peripherals,p_version)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q
  WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.discovered.adopt' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF o.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF o.primary_adopted_at IS NOT NULL THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 IF p_asset_id IS NULL THEN
  IF EXISTS(SELECT 1 FROM jsonb_each(p_fields) e
   WHERE e.key NOT IN ('name','kind','inventory_number','accounting','notes','department_id','location_id','user_id','responsible_id')
    OR jsonb_typeof(e.value) NOT IN ('string','null'))
  THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  name_val:=btrim(coalesce(p_fields->>'name',''));
  kind_val:=coalesce(p_fields->>'kind','');
  inv_val:=btrim(coalesce(p_fields->>'inventory_number',''));
  acc_val:=coalesce(nullif(btrim(coalesce(p_fields->>'accounting','')),''),'unrecorded');
  notes_val:=coalesce(p_fields->>'notes','');
  dept_id:=nullif(p_fields->>'department_id','')::uuid;
  loc_id:=nullif(p_fields->>'location_id','')::uuid;
  usr_id:=nullif(p_fields->>'user_id','')::uuid;
  resp_id:=nullif(p_fields->>'responsible_id','')::uuid;
  IF length(name_val) NOT BETWEEN 1 AND 255 OR kind_val NOT IN ('pc','server')
   OR length(inv_val)>128 OR length(notes_val)>4000
   OR acc_val NOT IN ('unrecorded','booked','written_off')
  THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  summary:=mirv_agent.strong_match_summary(o.org_id,o.id);
  IF summary->>'state'<>'unmatched' THEN
   RAISE EXCEPTION 'strong identifier conflict or existing candidate' USING ERRCODE='M0014'; END IF;
  IF EXISTS(SELECT 1 FROM mirv_agent.observation_assets m
    WHERE m.observation_id=o.id AND m.org_id=o.org_id AND m.removed_at IS NULL) THEN
   RAISE EXCEPTION 'already matched' USING ERRCODE='M0014'; END IF;
  host_fields:=coalesce(mirv_agent.primary_host_fields(o.id),'{}'::jsonb)||jsonb_build_object(
   'name',name_val,'kind',kind_val,'inventory_number',inv_val,'accounting',acc_val,'notes',notes_val,
   'department_id',dept_id::text,'location_id',loc_id::text,'user_id',usr_id::text,'responsible_id',resp_id::text);
  comps:=mirv_agent.primary_components_for_system(o.id);
  inv_result:=mirv_inv.primary_inventory('user',actor,o.org_id,NULL,host_fields,comps);
  host_asset:=(inv_result->>'host_id')::uuid;
  IF host_asset IS NULL THEN RAISE EXCEPTION 'primary inventory failed' USING ERRCODE='M0014'; END IF;
  PERFORM mirv_agent.apply_primary_result(o.org_id,o.id,host_asset,'user',actor,inv_result,'manual','manual_adopt_create');
 ELSE
  IF p_fields<>'{}'::jsonb THEN
   RAISE EXCEPTION 'invalid input' USING ERRCODE='22023';
  END IF;
  SELECT * INTO target_asset FROM mirv_inv.assets WHERE id=p_asset_id AND org_id=o.org_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'asset not found' USING ERRCODE='M0010'; END IF;
  IF target_asset.archived_at IS NOT NULL OR target_asset.disposition<>'retained'
   OR target_asset.kind NOT IN ('pc','server') THEN
   RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
  IF NOT mirv_agent.asset_observation_compatible(o.id,p_asset_id,false) THEN
   RAISE EXCEPTION 'incompatible asset type or manufacturer' USING ERRCODE='M0014'; END IF;
  summary:=mirv_agent.strong_match_summary(o.org_id,o.id);
  IF summary->>'state' IN ('ambiguous','conflict')
   OR (summary->>'state'='matched' AND NOT EXISTS(
    SELECT 1 FROM jsonb_array_elements_text(coalesce(summary->'asset_ids','[]'::jsonb)) sid WHERE sid=p_asset_id::text))
  THEN RAISE EXCEPTION 'strong identifier conflict' USING ERRCODE='M0014'; END IF;
  comps:=mirv_agent.primary_components_for_system(o.id);
  inv_result:=mirv_inv.primary_inventory('user',actor,o.org_id,p_asset_id,'{}'::jsonb,comps);
  host_asset:=p_asset_id;
  PERFORM mirv_agent.apply_primary_result(o.org_id,o.id,host_asset,'user',actor,inv_result,'manual','manual_adopt_link');
 END IF;
 SELECT * INTO host_row FROM mirv_inv.assets WHERE id=host_asset;

 FOR item IN SELECT value FROM jsonb_array_elements(p_peripherals) LOOP
  IF jsonb_typeof(item)<>'object'
   OR EXISTS(SELECT 1 FROM jsonb_each(item) e WHERE e.key NOT IN ('observation_id','include','inventory_number','asset_id','create_new')
     OR jsonb_typeof(e.value) NOT IN ('string','boolean','null'))
   OR (item ? 'create_new' AND jsonb_typeof(item->'create_new')<>'boolean') THEN
   RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  IF NOT coalesce((item->>'include')::boolean,false) THEN CONTINUE; END IF;
  idx:=idx+1;
  obs_id:=nullif(item->>'observation_id','')::uuid;
  IF obs_id IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  SELECT * INTO c FROM mirv_agent.observations
   WHERE id=obs_id AND org_id=o.org_id AND agent_id IS NOT DISTINCT FROM o.agent_id
    AND last_snapshot_id=o.last_snapshot_id AND entity_kind='component';
  IF NOT FOUND OR mirv_agent.observation_component_class(c.facts)<>'peripheral' THEN
   RAISE EXCEPTION 'invalid peripheral observation' USING ERRCODE='M0014'; END IF;
  inv_no:=btrim(coalesce(item->>'inventory_number',''));
  IF length(inv_no)>128 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  target_periph:=nullif(item->>'asset_id','')::uuid;
  create_new:=coalesce((item->>'create_new')::boolean,false);
  IF target_periph IS NOT NULL AND create_new THEN
   RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  status:='reused'; match_reason:='explicit';
  IF target_periph IS NOT NULL THEN
   SELECT * INTO periph_asset FROM mirv_inv.assets WHERE id=target_periph AND org_id=o.org_id FOR UPDATE;
   IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
   IF (periph_asset.kind<>'peripheral'
       AND NOT (periph_asset.kind='component' AND periph_asset.component_type IN ('monitor','peripheral')))
    OR periph_asset.archived_at IS NOT NULL OR periph_asset.disposition<>'retained'
    OR NOT mirv_agent.peripheral_compatible(o.org_id,obs_id,target_periph) THEN
    RAISE EXCEPTION 'incompatible or conflicting peripheral target' USING ERRCODE='M0014'; END IF;
  ELSIF create_new THEN
   cands:=mirv_agent.peripheral_candidates(o.org_id,obs_id);
   IF EXISTS(SELECT 1 FROM jsonb_array_elements(cands) e WHERE e->>'reason'='strong') THEN
    RAISE EXCEPTION 'strong identifier conflict or existing candidate' USING ERRCODE='M0014';
   END IF;
   match_reason:='explicit_new';
  ELSE
   cands:=mirv_agent.peripheral_candidates(o.org_id,obs_id);
   IF jsonb_array_length(cands)=1 AND cands->0->>'reason'='strong' THEN
    target_periph:=(cands->0->>'asset_id')::uuid; match_reason:='strong';
   ELSIF jsonb_array_length(cands)>0 THEN
    RAISE EXCEPTION 'ambiguous peripheral candidate' USING ERRCODE='M0014';
   END IF;
   IF target_periph IS NOT NULL AND NOT mirv_agent.peripheral_compatible(o.org_id,obs_id,target_periph) THEN
    RAISE EXCEPTION 'incompatible or conflicting peripheral target' USING ERRCODE='M0014';
   END IF;
  END IF;
  IF target_periph IS NULL THEN
   pf:=mirv_agent.peripheral_asset_fields(obs_id);
   IF pf IS NULL THEN RAISE EXCEPTION 'invalid peripheral observation' USING ERRCODE='M0014'; END IF;
   fields_json:=jsonb_build_object(
    'name',pf->>'name','kind','peripheral','inventory_number',inv_no,
    'serial_number',coalesce(pf->>'serial_number',''),'manufacturer',coalesce(pf->>'manufacturer',''),
    'allocation','service','condition','unknown','accounting',host_row.accounting,
    'obsolescence','unknown','supplier','','notes','primary_inventory',
    'department_id',host_row.department_id::text,'location_id',host_row.location_id::text,
    'user_id',host_row.user_id::text,'responsible_id',host_row.responsible_id::text);
   key_piece:=left(p_key,100)||':p'||idx::text;
   created:=mirv_inv.write(p_token,o.org_id,NULL,'create',0,key_piece,fields_json);
   target_periph:=nullif(created->>'id','')::uuid;
   IF target_periph IS NULL THEN RAISE EXCEPTION 'peripheral creation failed' USING ERRCODE='M0014'; END IF;
   UPDATE mirv_inv.assets SET origin='primary_inventory' WHERE id=target_periph;
   status:='created';
  END IF;
  IF NOT EXISTS(SELECT 1 FROM mirv_inv.links l
    WHERE l.asset_id=host_asset AND l.target_asset_id=target_periph
     OR l.asset_id=target_periph AND l.target_asset_id=host_asset) THEN
   SELECT version INTO host_version FROM mirv_inv.assets WHERE id=host_asset;
   SELECT version INTO periph_version FROM mirv_inv.assets WHERE id=target_periph;
   key_piece:=left(p_key,100)||':l'||idx::text;
   linked:=mirv_inv.write_link(p_token,host_asset,host_version,target_periph,periph_version,'asset','add',key_piece);
   host_version:=(linked->>'version')::integer;
  END IF;
  IF NOT EXISTS(SELECT 1 FROM mirv_agent.observation_assets m
    WHERE m.observation_id=obs_id AND m.org_id=o.org_id AND m.asset_id=target_periph AND m.removed_at IS NULL) THEN
   UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
    WHERE observation_id=obs_id AND org_id=o.org_id AND removed_at IS NULL;
   INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence,created_by)
   VALUES(o.org_id,obs_id,target_periph,'manual',
    jsonb_build_object('reason','peripheral_adopt','request_key',p_key),actor);
   UPDATE mirv_agent.observations SET match_state='matched',
    manual_action=CASE WHEN status='created' THEN 'created' ELSE 'linked' END,
    version=version+1 WHERE id=obs_id AND org_id=o.org_id;
  END IF;
  periph_results:=periph_results||jsonb_build_array(jsonb_build_object(
   'observation_id',obs_id,'asset_id',target_periph,'status',status,'reason',match_reason,'linked',true));
 END LOOP;

 PERFORM mirv_agent.reconcile_system(o.org_id,o.id);
 result:=jsonb_build_object(
  'asset_id',host_asset,
  'asset',mirv_inv.asset_json(host_asset),
  'observation_id',o.id,
  'host_created',coalesce((inv_result->>'host_created')::boolean,false),
  'components',coalesce(inv_result->'components','[]'::jsonb),
  'created_components',coalesce((inv_result->>'created_count')::integer,0),
  'peripherals',periph_results);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,o.org_id,'agent.discovered.adopt',p_key,fp,result);
 PERFORM mirv_agent.record_event(o.org_id,o.agent_id,'user',actor,'agent.discovered.adopt',
  'agent_observation',o.id,jsonb_build_object('asset_id',host_asset,
   'created_components',coalesce((inv_result->>'created_count')::integer,0),
   'peripherals_processed',jsonb_array_length(periph_results)));
 PERFORM mirv_agent.record_audit(o.org_id,'user',actor,'agent.discovered.adopt',
  'agent_observation',o.id,jsonb_build_object('asset_id',host_asset,
   'created_components',coalesce((inv_result->>'created_count')::integer,0),
   'peripherals_processed',jsonb_array_length(periph_results)));
 RETURN result;
 END
$$;

-- Report legacy name/weak/EDID links that 0.5.5 no longer accepts as automatic
-- identity. Existing links, cards and history remain untouched.
INSERT INTO mirv_agent.discrepancies(org_id,observation_id,asset_id,snapshot_id,kind,severity,details)
SELECT o.org_id,o.id,m.asset_id,o.last_snapshot_id,'accounting','warning',
 jsonb_build_object(
  'reason','peripheral_link_review','issue',x.issue,'requires_review',true,
  'observation_id',o.id,'linked_asset_id',m.asset_id,
  'observed_serial',coalesce((SELECT min(i.value_normalized) FROM mirv_agent.observation_identifiers i
   WHERE i.observation_id=o.id AND i.org_id=o.org_id AND i.kind='serial' AND i.strength='strong'),''),
  'target_serial',coalesce(a.serial_number,''),
  'observed_inventory_number',coalesce((SELECT min(i.value_normalized) FROM mirv_agent.observation_identifiers i
   WHERE i.observation_id=o.id AND i.org_id=o.org_id AND i.kind='inventory_number' AND i.strength='strong'),''),
  'target_inventory_number',coalesce(a.inventory_number,''))
FROM mirv_agent.observations o
JOIN mirv_agent.observation_assets m ON m.observation_id=o.id AND m.org_id=o.org_id AND m.removed_at IS NULL
JOIN mirv_inv.assets a ON a.id=m.asset_id
CROSS JOIN LATERAL (SELECT mirv_agent.peripheral_link_issue(o.id,m.asset_id) AS issue) x
WHERE o.entity_kind='component' AND mirv_agent.observation_component_class(o.facts)='peripheral'
 AND x.issue<>''
 AND NOT EXISTS(
  SELECT 1 FROM mirv_agent.discrepancies d
  WHERE d.org_id=o.org_id AND d.observation_id=o.id AND d.asset_id=m.asset_id
   AND d.status='open' AND d.details->>'reason'='peripheral_link_review');



REVOKE ALL ON FUNCTION mirv_agent.peripheral_strong_match(uuid,uuid,uuid),
 mirv_agent.peripheral_asset_has_strong(uuid,uuid),
 mirv_agent.peripheral_candidates(uuid,uuid),
 mirv_agent.peripheral_link_issue(uuid,uuid),
 mirv_agent.discovered_adoption_preview(bytea,uuid,uuid),
 mirv_agent.discovered_adopt(bytea,uuid,uuid,jsonb,jsonb,text,integer)
 FROM PUBLIC,mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_agent.discovered_adoption_preview(bytea,uuid,uuid),
 mirv_agent.discovered_adopt(bytea,uuid,uuid,jsonb,jsonb,text,integer)
 TO mirv_runtime;
