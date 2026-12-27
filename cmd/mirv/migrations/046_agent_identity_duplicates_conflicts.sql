-- TMS #222 second owner review 25.12: preserve multiplicity of identical
-- components without unique identifiers, exclude organization-wide component
-- duplicates/type mismatches with explicit conflict/manual candidates, recheck
-- host binding on stock suggestion confirmation and flag component bindings
-- left on a previous PC after manual host rebinding. No automatic movement or
-- new accounting subsystem.
CREATE FUNCTION mirv_agent.asset_type_matches(p_obs uuid,p_kind text) RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
 SELECT coalesce((SELECT CASE
   WHEN o.entity_kind='system' THEN p_kind IN ('server','pc','network','peripheral')
   WHEN o.entity_kind='component' THEN p_kind='component'
   ELSE false END
  FROM mirv_agent.observations o WHERE o.id=p_obs),false)
$$;

CREATE OR REPLACE FUNCTION mirv_agent.asset_candidates(p_org uuid,p_obs uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT coalesce(jsonb_agg(jsonb_build_object('asset_id',a.id,'name',a.name,'inventory_number',a.inventory_number,
  'serial_number',a.serial_number,'accounting',a.accounting,'archived_at',a.archived_at,
  'parent_id',a.parent_id) ORDER BY a.name,a.id),'[]'::jsonb)
 FROM mirv_inv.assets a
 WHERE a.org_id=p_org AND a.archived_at IS NULL AND a.disposition='retained'
 AND mirv_agent.asset_type_matches(p_obs,a.kind)
 AND (
  EXISTS (SELECT 1 FROM mirv_agent.observation_identifiers i
   WHERE i.observation_id=p_obs AND i.org_id=p_org AND i.strength='strong'
    AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,a.serial_number,a.inventory_number))
  OR EXISTS (SELECT 1 FROM mirv_agent.observation_identifiers i
   WHERE i.observation_id=p_obs AND i.org_id=p_org AND i.strength='weak' AND i.value_normalized<>''
    AND ((i.kind IN ('hostname','fqdn','name') AND mirv_agent.normalize_text_key(a.name)=i.value_normalized)
     OR (i.kind='asset_tag' AND mirv_agent.normalize_identifier('asset_tag',a.inventory_number)=i.value_normalized)))
 )
$$;

CREATE OR REPLACE FUNCTION mirv_agent.strong_match_summary(p_org uuid,p_obs uuid) RETURNS jsonb
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE multi boolean:=false; assets jsonb:='[]'::jsonb;
 BEGIN
 WITH ids AS (
  SELECT DISTINCT i.kind,i.value_normalized
  FROM mirv_agent.observation_identifiers i
  WHERE i.observation_id=p_obs AND i.org_id=p_org AND i.strength='strong'
   AND i.value_normalized<>''
 ),
 matches AS (
  SELECT ids.kind,ids.value_normalized,array_agg(DISTINCT a.id ORDER BY a.id) AS asset_ids
  FROM ids
  JOIN mirv_inv.assets a ON a.org_id=p_org AND a.archived_at IS NULL
   AND a.disposition='retained' AND a.parent_id IS NULL
   AND mirv_agent.asset_type_matches(p_obs,a.kind)
   AND mirv_agent.asset_identifier_match(ids.kind,ids.value_normalized,a.serial_number,a.inventory_number)
  GROUP BY ids.kind,ids.value_normalized
 )
 SELECT
  coalesce(bool_or(cardinality(asset_ids)>1),false),
  coalesce((SELECT jsonb_agg(DISTINCT x ORDER BY x) FROM (SELECT unnest(asset_ids) AS x FROM matches) u),'[]'::jsonb)
 INTO multi,assets FROM matches;
 RETURN jsonb_build_object('multi',multi,'asset_ids',assets,
  'state',CASE WHEN jsonb_array_length(assets)=0 THEN 'unmatched'
   WHEN multi THEN 'ambiguous'
   WHEN jsonb_array_length(assets)>1 THEN 'conflict'
   ELSE 'matched' END);
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.primary_components_for_system(p_system uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT coalesce(jsonb_agg(mirv_agent.primary_component_payload(x.id) ORDER BY x.id),'[]'::jsonb)
 FROM (
  SELECT o.id FROM mirv_agent.observations s
  JOIN mirv_agent.observations o ON o.org_id=s.org_id
   AND o.agent_id IS NOT DISTINCT FROM s.agent_id
   AND o.last_snapshot_id=s.last_snapshot_id
   AND o.entity_kind='component'
   AND o.manual_action NOT IN ('ignored','unlinked')
  WHERE s.id=p_system AND s.entity_kind='system'
  ORDER BY o.id LIMIT 512
 ) x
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
    WHERE e.key NOT IN ('observation_id','name','serial_number','inventory_number','component')
     OR jsonb_typeof(e.value) NOT IN ('string','null'))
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
      OR (ser='' AND inv<>'' AND mirv_agent.normalize_identifier('inventory_number',a.inventory_number)=mirv_agent.normalize_identifier('inventory_number',inv))
      OR (ser='' AND inv='' AND a.parent_id=host.id
       AND mirv_agent.normalize_text_key(a.name)=mirv_agent.normalize_text_key(nm)
       AND NOT (a.id=ANY(assigned_ids)))
      OR (obs_id IS NOT NULL AND EXISTS(SELECT 1 FROM mirv_agent.observation_assets m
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

CREATE OR REPLACE FUNCTION mirv_agent.apply_primary_result(p_org uuid,p_system uuid,p_host_asset uuid,p_actor_type text,p_actor uuid,
 p_result jsonb,p_host_match_type text,p_reason text) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE item jsonb; comp_obs uuid; asset uuid; created boolean; host_action text; item_state text;
 BEGIN
 host_action:=CASE WHEN coalesce((p_result->>'host_created')::boolean,false) THEN 'created' ELSE 'linked' END;
 FOR item IN SELECT value FROM jsonb_array_elements(coalesce(p_result->'components','[]'::jsonb)) LOOP
  comp_obs:=nullif(item->>'observation_id','')::uuid;
  asset:=nullif(item->>'asset_id','')::uuid;
  created:=coalesce((item->>'created')::boolean,false);
  item_state:=coalesce(item->>'state','');
  IF comp_obs IS NOT NULL AND asset IS NOT NULL THEN
   UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
    WHERE observation_id=comp_obs AND removed_at IS NULL;
   INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence,created_by)
   VALUES(p_org,comp_obs,asset,'manual',jsonb_build_object('reason',p_reason,'origin','primary_inventory','created',created),
    CASE WHEN p_actor_type='user' THEN p_actor ELSE NULL END);
   UPDATE mirv_agent.observations SET match_state='matched',
    manual_action=CASE WHEN created THEN 'created' ELSE 'linked' END,version=version+1
    WHERE id=comp_obs AND org_id=p_org;
   UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
    WHERE org_id=p_org AND observation_id=comp_obs AND status='suggested';
  ELSIF comp_obs IS NOT NULL AND item_state IN ('conflict','ambiguous') THEN
   UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
    WHERE observation_id=comp_obs AND removed_at IS NULL;
   UPDATE mirv_agent.observations SET match_state=item_state,manual_action='',version=version+1
    WHERE id=comp_obs AND org_id=p_org;
   UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
    WHERE org_id=p_org AND observation_id=comp_obs AND status='suggested';
  END IF;
 END LOOP;
 UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
  WHERE observation_id=p_system AND removed_at IS NULL;
 INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence,created_by)
 VALUES(p_org,p_system,p_host_asset,p_host_match_type,
  jsonb_build_object('reason',p_reason,'origin','primary_inventory','host_created',
   coalesce((p_result->>'host_created')::boolean,false)),
  CASE WHEN p_actor_type='user' THEN p_actor ELSE NULL END);
 UPDATE mirv_agent.observations SET match_state='matched',manual_action=host_action,
  primary_adopted_at=coalesce(primary_adopted_at,clock_timestamp()),version=version+1
  WHERE id=p_system AND org_id=p_org;
 UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
  WHERE org_id=p_org AND observation_id=p_system AND status='suggested';
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.process_observations(p_org uuid,p_agent uuid,p_snapshot uuid,p_observations jsonb)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE item record; ident record; obs_id uuid; existing_obs mirv_agent.observations%ROWTYPE;
  okey text; norm text; match_summary jsonb; active_asset uuid; active_name text; strong_serial text;
  prev_snapshot uuid; prev_obs jsonb:='[]'::jsonb;
  cur_snapshot_summary jsonb; prev_snapshot_summary jsonb;
  hostname text; disc_id uuid; host_asset uuid; stock_id uuid; stock_count integer;
  skip_diff boolean:=false; handled boolean; rr record;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 IF p_observations IS NULL OR jsonb_typeof(p_observations)<>'array' OR jsonb_array_length(p_observations)>5000 THEN
  RAISE EXCEPTION 'invalid observations' USING ERRCODE='22023';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM mirv_agent.snapshots WHERE id=p_snapshot AND org_id=p_org) THEN
  RAISE EXCEPTION 'invalid snapshot' USING ERRCODE='22023';
 END IF;
 IF p_agent IS NOT NULL THEN
  SELECT id INTO prev_snapshot FROM mirv_agent.snapshots
   WHERE org_id=p_org AND agent_id=p_agent AND id<>p_snapshot
   ORDER BY received_at DESC,id DESC LIMIT 1;
  IF prev_snapshot IS NOT NULL THEN
   SELECT coalesce(jsonb_agg(jsonb_build_object(
     'id',o.id,'entity_kind',o.entity_kind,'identity_key',o.identity_key,'facts',o.facts,
     'snapshot_id',o.last_snapshot_id,'manual_action',o.manual_action,
     'identifiers',(SELECT coalesce(jsonb_agg(jsonb_build_object('kind',i.kind,'value',i.value_normalized,'strength',i.strength) ORDER BY i.kind,i.value_normalized),'[]'::jsonb)
       FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id)) ORDER BY o.id),'[]'::jsonb)
   INTO prev_obs FROM mirv_agent.observations o
   WHERE o.org_id=p_org AND o.agent_id=p_agent AND o.last_snapshot_id=prev_snapshot;
  END IF;
 END IF;
 FOR item IN SELECT x.kind,x.facts,x.identifiers FROM jsonb_to_recordset(p_observations) AS x(kind text,facts jsonb,identifiers jsonb) LOOP
  IF item.kind IS NULL OR item.kind NOT IN ('system','component') OR item.facts IS NULL OR jsonb_typeof(item.facts)<>'object'
   OR octet_length(item.facts::text)>65536 OR item.identifiers IS NULL OR jsonb_typeof(item.identifiers)<>'array' OR jsonb_array_length(item.identifiers)>256
  THEN RAISE EXCEPTION 'invalid observation' USING ERRCODE='22023'; END IF;
  FOR ident IN SELECT x.kind,x.value,x.strength,x.source_key FROM jsonb_to_recordset(item.identifiers) AS x(kind text,value text,strength text,source_key text) LOOP
   IF ident.kind IS NULL OR length(ident.kind) NOT BETWEEN 1 AND 64 OR ident.strength IS NULL OR ident.strength NOT IN ('strong','weak')
    OR ident.value IS NULL OR length(ident.value)>512
   THEN RAISE EXCEPTION 'invalid identifier' USING ERRCODE='22023'; END IF;
  END LOOP;
 END LOOP;
 FOR item IN
  WITH raw AS (
   SELECT e.value->>'kind' AS kind,e.value->'facts' AS facts,e.value->'identifiers' AS identifiers,e.ord
   FROM jsonb_array_elements(p_observations) WITH ORDINALITY AS e(value,ord)
  ),
  parsed AS (
   SELECT raw.kind,raw.facts,raw.identifiers,raw.ord,
    mirv_agent.observation_identity(raw.kind,raw.facts,raw.identifiers) AS base_key
   FROM raw
  ),
  ranked AS (
   SELECT parsed.kind,parsed.facts,parsed.identifiers,parsed.ord,parsed.base_key,
    row_number() OVER (PARTITION BY parsed.base_key
     ORDER BY parsed.facts::text,parsed.identifiers::text,parsed.ord) AS occurrence
   FROM parsed
  )
  SELECT kind,facts,identifiers,
   CASE WHEN kind='system' THEN 'system'
    WHEN occurrence=1 THEN base_key
    ELSE base_key||'#occ:'||occurrence END AS okey
  FROM ranked ORDER BY ord LOOP
  obs_id:=NULL;
  okey:=item.okey;
  IF p_agent IS NOT NULL THEN
   SELECT * INTO existing_obs FROM mirv_agent.observations o
    WHERE o.org_id=p_org AND o.agent_id=p_agent AND o.identity_key=okey
    ORDER BY o.first_seen_at,o.id LIMIT 1 FOR UPDATE;
   IF FOUND THEN
    obs_id:=existing_obs.id;
    UPDATE mirv_agent.observations SET last_snapshot_id=p_snapshot,facts=item.facts,
     last_seen_at=clock_timestamp(),version=version+1 WHERE id=obs_id;
    DELETE FROM mirv_agent.observation_identifiers WHERE observation_id=obs_id;
   END IF;
  END IF;
  IF obs_id IS NULL THEN
   INSERT INTO mirv_agent.observations(org_id,agent_id,snapshot_id,last_snapshot_id,entity_kind,facts,identity_key,last_seen_at)
   VALUES(p_org,p_agent,p_snapshot,p_snapshot,item.kind,item.facts,okey,clock_timestamp()) RETURNING id INTO obs_id;
  END IF;
  FOR ident IN SELECT x.kind,x.value,x.strength,x.source_key FROM jsonb_to_recordset(item.identifiers) AS x(kind text,value text,strength text,source_key text) LOOP
   norm:=mirv_agent.normalize_identifier(ident.kind,ident.value);
   IF norm='' THEN CONTINUE; END IF;
   INSERT INTO mirv_agent.observation_identifiers(observation_id,org_id,kind,value_normalized,strength,source_key)
   VALUES(obs_id,p_org,ident.kind,norm,ident.strength,coalesce(ident.source_key,''))
   ON CONFLICT DO NOTHING;
  END LOOP;
  SELECT * INTO existing_obs FROM mirv_agent.observations WHERE id=obs_id;
  handled:=false;
  IF existing_obs.manual_action='ignored' THEN
   UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
    WHERE observation_id=obs_id AND removed_at IS NULL;
   UPDATE mirv_agent.observations SET match_state='ignored' WHERE id=obs_id;
   handled:=true;
  ELSIF existing_obs.manual_action='unlinked' THEN
   UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
    WHERE observation_id=obs_id AND removed_at IS NULL;
   UPDATE mirv_agent.observations SET match_state='unmatched' WHERE id=obs_id;
   handled:=true;
  ELSIF existing_obs.manual_action IN ('linked','created') THEN
   SELECT m.asset_id INTO active_asset FROM mirv_agent.observation_assets m
    JOIN mirv_inv.assets a ON a.id=m.asset_id AND a.org_id=p_org AND a.archived_at IS NULL AND a.disposition='retained'
    WHERE m.observation_id=obs_id AND m.org_id=p_org AND m.removed_at IS NULL
    ORDER BY m.created_at DESC LIMIT 1;
   IF active_asset IS NOT NULL THEN
    UPDATE mirv_agent.observations SET match_state='matched' WHERE id=obs_id;
   ELSE
    UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
     WHERE observation_id=obs_id AND removed_at IS NULL;
    UPDATE mirv_agent.observations SET match_state='unmatched',manual_action='' WHERE id=obs_id;
    existing_obs.manual_action:='';
   END IF;
   handled:=active_asset IS NOT NULL;
  END IF;
  IF NOT handled THEN
   match_summary:=mirv_agent.strong_match_summary(p_org,obs_id);
   IF match_summary->>'state'='matched' THEN
    active_asset:=(match_summary->'asset_ids'->>0)::uuid;
    UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
     WHERE observation_id=obs_id AND removed_at IS NULL
      AND (asset_id IS DISTINCT FROM active_asset OR match_type<>'auto_strong');
    IF NOT EXISTS(SELECT 1 FROM mirv_agent.observation_assets m
      WHERE m.observation_id=obs_id AND m.org_id=p_org AND m.removed_at IS NULL
       AND m.asset_id=active_asset AND m.match_type='auto_strong') THEN
     INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence)
     VALUES(p_org,obs_id,active_asset,'auto_strong',jsonb_build_object('reason','strong_identifier'));
    END IF;
    UPDATE mirv_agent.observations SET match_state='matched' WHERE id=obs_id;
    IF item.kind='system' THEN
     SELECT name INTO active_name FROM mirv_inv.assets WHERE id=active_asset;
     hostname:=coalesce(item.facts->>'hostname',item.facts->>'name','');
     IF hostname<>'' AND lower(btrim(hostname))<>lower(btrim(coalesce(active_name,''))) THEN
      INSERT INTO mirv_agent.discrepancies(org_id,observation_id,asset_id,snapshot_id,kind,severity,details)
      VALUES(p_org,obs_id,active_asset,p_snapshot,'changed','warning',
       jsonb_build_object('observed_hostname',hostname,'asset_name',active_name))
      RETURNING id INTO disc_id;
      PERFORM mirv_agent.record_event(p_org,p_agent,'system',NULL,'agent.discrepancy.detected','agent_discrepancy',disc_id,
       jsonb_build_object('kind','changed','observation_id',obs_id));
      PERFORM mirv_agent.record_audit(p_org,'system',NULL,'agent.discrepancy.detected','agent_discrepancy',disc_id,
       jsonb_build_object('kind','changed','observation_id',obs_id));
     END IF;
    END IF;
   ELSIF match_summary->>'state' IN ('ambiguous','conflict') THEN
    UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
     WHERE observation_id=obs_id AND removed_at IS NULL;
    UPDATE mirv_agent.observations SET match_state=match_summary->>'state' WHERE id=obs_id;
   ELSE
    UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
     WHERE observation_id=obs_id AND removed_at IS NULL;
    UPDATE mirv_agent.observations SET match_state='unmatched' WHERE id=obs_id;
   END IF;
  END IF;
 END LOOP;
 -- Re-evaluate every suggestion on a new snapshot; old suggestions become
 -- stale and only justified, unique warehouse matches are suggested anew.
 UPDATE mirv_agent.stock_suggestions g SET status='stale',version=version+1,updated_at=clock_timestamp()
 WHERE g.org_id=p_org AND g.status='suggested' AND EXISTS (
  SELECT 1 FROM mirv_agent.observations o
  WHERE o.id=g.observation_id AND o.org_id=p_org
   AND ((p_agent IS NOT NULL AND o.agent_id=p_agent)
    OR (p_agent IS NULL AND o.agent_id IS NULL AND EXISTS (
      SELECT 1 FROM mirv_agent.observations n
      WHERE n.org_id=p_org AND n.last_snapshot_id=p_snapshot AND n.identity_key=o.identity_key))));
 SELECT m.asset_id INTO host_asset FROM mirv_agent.observations o
  JOIN mirv_agent.observation_assets m ON m.observation_id=o.id AND m.org_id=o.org_id AND m.removed_at IS NULL
  JOIN mirv_inv.assets a ON a.id=m.asset_id AND a.org_id=o.org_id AND a.archived_at IS NULL
  WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM p_agent AND o.last_snapshot_id=p_snapshot
   AND o.entity_kind='system' AND o.match_state='matched'
  ORDER BY o.first_seen_at DESC,o.id DESC LIMIT 1;
 FOR rr IN SELECT o.id,o.facts FROM mirv_agent.observations o
   WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM p_agent AND o.last_snapshot_id=p_snapshot
    AND o.entity_kind='component' AND o.match_state='unmatched' AND o.manual_action=''
    AND NOT EXISTS(SELECT 1 FROM mirv_agent.stock_suggestions g
     WHERE g.org_id=p_org AND g.observation_id=o.id AND g.status IN ('confirmed','rejected')) LOOP
  SELECT i.value_normalized INTO strong_serial FROM mirv_agent.observation_identifiers i
   WHERE i.observation_id=rr.id AND i.org_id=p_org AND i.strength='strong' AND i.kind='serial'
   ORDER BY i.value_normalized LIMIT 1;
  IF coalesce(strong_serial,'')<>'' THEN
   SELECT count(*) INTO stock_count FROM mirv_inv.stock_items si
    WHERE si.org_id=p_org AND si.archived_at IS NULL AND si.unit='piece'
     AND coalesce((SELECT sum(l.quantity) FROM mirv_inv.stock_lots l WHERE l.item_id=si.id),0)>0
     AND EXISTS(SELECT 1 FROM unnest(ARRAY[rr.facts->>'model',rr.facts->>'name',rr.facts->>'part_number']) v
      WHERE mirv_agent.normalize_text_key(v)<>''
       AND mirv_agent.normalize_text_key(v)=mirv_agent.normalize_text_key(si.name));
   IF stock_count=1 THEN
    SELECT si.id INTO stock_id FROM mirv_inv.stock_items si
     WHERE si.org_id=p_org AND si.archived_at IS NULL AND si.unit='piece'
      AND coalesce((SELECT sum(l.quantity) FROM mirv_inv.stock_lots l WHERE l.item_id=si.id),0)>0
      AND EXISTS(SELECT 1 FROM unnest(ARRAY[rr.facts->>'model',rr.facts->>'name',rr.facts->>'part_number']) v
       WHERE mirv_agent.normalize_text_key(v)<>''
        AND mirv_agent.normalize_text_key(v)=mirv_agent.normalize_text_key(si.name))
     ORDER BY si.id LIMIT 1;
    INSERT INTO mirv_agent.stock_suggestions(org_id,observation_id,serial_normalized,
     candidate_asset_id,candidate_stock_item_id,details)
    VALUES(p_org,rr.id,left(strong_serial,512),
     host_asset,stock_id,
     jsonb_build_object('reason','warehouse_component_match','component',rr.facts->>'component',
      'hostname',coalesce(rr.facts->>'hostname',rr.facts->>'name',''),
      'observed_model',rr.facts->>'model','observed_name',rr.facts->>'name',
      'observed_part_number',rr.facts->>'part_number',
      'host_asset_id',host_asset));
   END IF;
  END IF;
 END LOOP;
 IF p_agent IS NOT NULL AND prev_snapshot IS NOT NULL THEN
  SELECT summary INTO cur_snapshot_summary FROM mirv_agent.snapshots WHERE id=p_snapshot;
  SELECT summary INTO prev_snapshot_summary FROM mirv_agent.snapshots WHERE id=prev_snapshot;
  skip_diff:=coalesce(jsonb_array_length(cur_snapshot_summary->'errors'),0)>0
   OR EXISTS(SELECT 1 FROM jsonb_array_elements(coalesce(cur_snapshot_summary->'warnings','[]'::jsonb)) w
     WHERE coalesce(w->>'code','') LIKE 'collector.%');
  IF NOT skip_diff THEN
   FOR rr IN SELECT o.id,o.facts,p.facts AS prev_facts,o.identity_key
     FROM mirv_agent.observations o
     JOIN LATERAL (
      SELECT p.facts FROM jsonb_to_recordset(prev_obs) AS p(id uuid,entity_kind text,identity_key text,facts jsonb,identifiers jsonb,snapshot_id uuid,manual_action text)
      WHERE p.identity_key=o.identity_key AND p.entity_kind='component' LIMIT 1
     ) p ON true
     WHERE o.org_id=p_org AND o.agent_id=p_agent AND o.last_snapshot_id=p_snapshot
      AND o.entity_kind='component' AND p.facts IS NOT NULL AND p.facts::text<>o.facts::text
     LOOP
    SELECT m.asset_id INTO active_asset FROM mirv_agent.observation_assets m
     WHERE m.observation_id=rr.id AND m.org_id=p_org AND m.removed_at IS NULL LIMIT 1;
    INSERT INTO mirv_agent.discrepancies(org_id,observation_id,asset_id,snapshot_id,kind,severity,details)
    VALUES(p_org,rr.id,active_asset,p_snapshot,'changed','info',
     jsonb_build_object('component',rr.facts->>'component','previous_facts',rr.prev_facts,
      'facts',rr.facts,'identity_key',rr.identity_key))
    RETURNING id INTO disc_id;
    PERFORM mirv_agent.record_event(p_org,p_agent,'system',NULL,'agent.discrepancy.detected','agent_discrepancy',disc_id,
     jsonb_build_object('kind','changed','observation_id',rr.id));
    PERFORM mirv_agent.record_audit(p_org,'system',NULL,'agent.discrepancy.detected','agent_discrepancy',disc_id,
     jsonb_build_object('kind','changed','observation_id',rr.id));
   END LOOP;
   FOR rr IN SELECT p.id,p.entity_kind,p.identity_key,p.facts,p.identifiers
     FROM jsonb_to_recordset(prev_obs) AS p(id uuid,entity_kind text,identity_key text,facts jsonb,identifiers jsonb,snapshot_id uuid,manual_action text)
     WHERE p.entity_kind='component'
      AND NOT EXISTS(SELECT 1 FROM mirv_agent.observations o
       WHERE o.org_id=p_org AND o.agent_id=p_agent AND o.identity_key=p.identity_key
        AND o.last_snapshot_id=p_snapshot)
     LOOP
    SELECT m.asset_id INTO active_asset FROM mirv_agent.observation_assets m
     WHERE m.observation_id=rr.id AND m.org_id=p_org AND m.removed_at IS NULL LIMIT 1;
    INSERT INTO mirv_agent.discrepancies(org_id,observation_id,asset_id,snapshot_id,kind,severity,details)
    VALUES(p_org,rr.id,active_asset,p_snapshot,'missing','warning',
     jsonb_build_object('component',rr.facts->>'component','facts',rr.facts,'identifiers',rr.identifiers,
      'identity_key',rr.identity_key,'previous_snapshot_id',prev_snapshot))
    RETURNING id INTO disc_id;
    PERFORM mirv_agent.record_event(p_org,p_agent,'system',NULL,'agent.discrepancy.detected','agent_discrepancy',disc_id,
     jsonb_build_object('kind','missing','observation_id',rr.id));
    PERFORM mirv_agent.record_audit(p_org,'system',NULL,'agent.discrepancy.detected','agent_discrepancy',disc_id,
     jsonb_build_object('kind','missing','observation_id',rr.id));
   END LOOP;
   FOR rr IN SELECT o.id,o.entity_kind,o.identity_key,o.facts FROM mirv_agent.observations o
     WHERE o.org_id=p_org AND o.agent_id=p_agent AND o.last_snapshot_id=p_snapshot AND o.entity_kind='component'
      AND NOT EXISTS(SELECT 1 FROM jsonb_to_recordset(prev_obs) AS p(id uuid,entity_kind text,identity_key text,facts jsonb,identifiers jsonb,snapshot_id uuid,manual_action text)
       WHERE p.identity_key=o.identity_key)
     LOOP
    SELECT m.asset_id INTO active_asset FROM mirv_agent.observation_assets m
     WHERE m.observation_id=rr.id AND m.org_id=p_org AND m.removed_at IS NULL LIMIT 1;
    INSERT INTO mirv_agent.discrepancies(org_id,observation_id,asset_id,snapshot_id,kind,severity,details)
    VALUES(p_org,rr.id,active_asset,p_snapshot,'added','info',
     jsonb_build_object('component',rr.facts->>'component','facts',rr.facts,'identity_key',rr.identity_key))
    RETURNING id INTO disc_id;
    PERFORM mirv_agent.record_event(p_org,p_agent,'system',NULL,'agent.discrepancy.detected','agent_discrepancy',disc_id,
     jsonb_build_object('kind','added','observation_id',rr.id));
    PERFORM mirv_agent.record_audit(p_org,'system',NULL,'agent.discrepancy.detected','agent_discrepancy',disc_id,
     jsonb_build_object('kind','added','observation_id',rr.id));
   END LOOP;
  END IF;
 END IF;
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.discovered_match(p_token bytea,p_id uuid,p_action text,p_asset uuid,p_key text,p_version integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; o mirv_agent.observations%ROWTYPE; role_name text; fp bytea;
  prior mirv_agent.agent_requests%ROWTYPE; result jsonb; summary jsonb; target_asset mirv_inv.assets%ROWTYPE;
  host_fields jsonb; comps jsonb; inv_result jsonb; host_asset uuid; prev_host_id uuid;
  mismatch_obs uuid[]:='{}'; mismatch_assets uuid[]:='{}'; disc_id uuid; rr record;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_action IS NULL OR p_action NOT IN ('link_existing','create_asset','ignore','unlink')
  OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' OR p_version IS NULL OR p_version NOT BETWEEN 0 AND 2147483646
  OR (p_action='link_existing' AND p_asset IS NULL) OR (p_action<>'link_existing' AND p_asset IS NOT NULL)
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO o FROM mirv_agent.observations WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,o.org_id);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF EXISTS(SELECT 1 FROM mirv.organizations WHERE id=o.org_id AND archived_at IS NOT NULL) THEN
  RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.discovered.match',p_id,p_action,p_asset,p_version)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.discovered.match' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF p_version>0 AND o.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF o.entity_kind='system' THEN
  SELECT m.asset_id INTO prev_host_id FROM mirv_agent.observation_assets m
   JOIN mirv_inv.assets a ON a.id=m.asset_id AND a.org_id=o.org_id AND a.archived_at IS NULL
    AND a.disposition='retained' AND a.kind IN ('server','pc','network','peripheral')
   WHERE m.observation_id=p_id AND m.org_id=o.org_id AND m.removed_at IS NULL
   ORDER BY m.created_at DESC LIMIT 1;
 END IF;
 IF p_action='link_existing' THEN
  SELECT * INTO target_asset FROM mirv_inv.assets WHERE id=p_asset AND org_id=o.org_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'asset not found' USING ERRCODE='M0010'; END IF;
  IF target_asset.archived_at IS NOT NULL OR target_asset.disposition<>'retained' THEN
   RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
  IF NOT mirv_agent.asset_type_matches(p_id,target_asset.kind) THEN
   RAISE EXCEPTION 'incompatible asset type' USING ERRCODE='M0014'; END IF;
  IF o.entity_kind='system' AND o.primary_adopted_at IS NULL THEN
   comps:=mirv_agent.primary_components_for_system(o.id);
   inv_result:=mirv_inv.primary_inventory('user',actor,o.org_id,p_asset,'{}'::jsonb,comps);
   PERFORM mirv_agent.apply_primary_result(o.org_id,o.id,p_asset,'user',actor,
    inv_result,'manual','manual_link_existing');
   host_asset:=p_asset;
  ELSE
   UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp() WHERE observation_id=p_id AND removed_at IS NULL;
   INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence,created_by)
   VALUES(o.org_id,p_id,p_asset,'manual',jsonb_build_object('actor_id',actor,'action','link_existing'),actor);
   UPDATE mirv_agent.observations SET match_state='matched',manual_action='linked',version=version+1 WHERE id=p_id;
   UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
    WHERE org_id=o.org_id AND observation_id=p_id AND status='suggested';
   host_asset:=p_asset;
  END IF;
  IF o.entity_kind='system' AND prev_host_id IS NOT NULL AND prev_host_id<>p_asset THEN
   FOR rr IN SELECT m.observation_id,m.asset_id FROM mirv_agent.observation_assets m
    JOIN mirv_inv.assets a ON a.id=m.asset_id AND a.org_id=o.org_id AND a.parent_id=prev_host_id
    JOIN mirv_agent.observations cobs ON cobs.id=m.observation_id AND cobs.org_id=o.org_id AND cobs.entity_kind='component'
    WHERE m.org_id=o.org_id AND m.removed_at IS NULL
    ORDER BY m.observation_id LOOP
    mismatch_obs:=array_append(mismatch_obs,rr.observation_id);
    mismatch_assets:=array_append(mismatch_assets,rr.asset_id);
   END LOOP;
   IF cardinality(mismatch_assets)>0 THEN
    FOR rr IN SELECT unnest(mismatch_obs) AS observation_id LOOP
     UPDATE mirv_agent.observations SET match_state='conflict',version=version+1
      WHERE id=rr.observation_id AND org_id=o.org_id AND manual_action NOT IN ('ignored','unlinked');
    END LOOP;
    INSERT INTO mirv_agent.discrepancies(org_id,observation_id,asset_id,snapshot_id,kind,severity,details)
    VALUES(o.org_id,p_id,p_asset,o.last_snapshot_id,'accounting','warning',
     jsonb_build_object('reason','component_host_mismatch','previous_host_id',prev_host_id,'new_host_id',p_asset,
      'component_observation_ids',to_jsonb(mismatch_obs),'component_asset_ids',to_jsonb(mismatch_assets)))
    RETURNING id INTO disc_id;
    PERFORM mirv_agent.record_event(o.org_id,o.agent_id,'user',actor,'agent.discrepancy.detected',
     'agent_discrepancy',disc_id,jsonb_build_object('kind','accounting','observation_id',p_id,
      'previous_host_id',prev_host_id));
    PERFORM mirv_agent.record_audit(o.org_id,'user',actor,'agent.discrepancy.detected',
     'agent_discrepancy',disc_id,jsonb_build_object('kind','accounting','observation_id',p_id,
      'previous_host_id',prev_host_id));
   END IF;
  END IF;
 ELSIF p_action='create_asset' THEN
  IF o.entity_kind<>'system' THEN RAISE EXCEPTION 'invalid observation kind' USING ERRCODE='M0014'; END IF;
  IF EXISTS(SELECT 1 FROM mirv_agent.observation_assets m WHERE m.observation_id=p_id AND m.removed_at IS NULL)
  THEN RAISE EXCEPTION 'already matched' USING ERRCODE='M0014'; END IF;
  summary:=mirv_agent.strong_match_summary(o.org_id,p_id);
  IF jsonb_array_length(coalesce(summary->'asset_ids','[]'::jsonb))>0 THEN
   RAISE EXCEPTION 'strong identifier conflict or existing candidate' USING ERRCODE='M0014';
  END IF;
  host_fields:=mirv_agent.primary_host_fields(o.id);
  IF host_fields IS NULL THEN RAISE EXCEPTION 'invalid observation' USING ERRCODE='M0014'; END IF;
  comps:=mirv_agent.primary_components_for_system(o.id);
  inv_result:=mirv_inv.primary_inventory('user',actor,o.org_id,NULL,host_fields,comps);
  host_asset:=(inv_result->>'host_id')::uuid;
  PERFORM mirv_agent.apply_primary_result(o.org_id,o.id,host_asset,'user',actor,
   inv_result,'manual','manual_create_asset');
 ELSIF p_action='ignore' THEN
  UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp() WHERE observation_id=p_id AND removed_at IS NULL;
  UPDATE mirv_agent.observations SET match_state='ignored',manual_action='ignored',version=version+1 WHERE id=p_id;
  UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
   WHERE org_id=o.org_id AND observation_id=p_id AND status='suggested';
  host_asset:=NULL;
 ELSE
  UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp() WHERE observation_id=p_id AND removed_at IS NULL;
  UPDATE mirv_agent.observations SET match_state='unmatched',manual_action='unlinked',version=version+1 WHERE id=p_id;
  UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
   WHERE org_id=o.org_id AND observation_id=p_id AND status='suggested';
  host_asset:=NULL;
 END IF;
 result:=mirv_agent.observation_json(p_id);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,o.org_id,'agent.discovered.match',p_key,fp,result);
 PERFORM mirv_agent.record_event(o.org_id,o.agent_id,'user',actor,'agent.discovered.'||p_action,'agent_observation',p_id,
  jsonb_build_object('asset_id',coalesce(p_asset,host_asset)));
 PERFORM mirv_agent.record_audit(o.org_id,'user',actor,'agent.discovered.'||p_action,'agent_observation',p_id,
  jsonb_build_object('asset_id',coalesce(p_asset,host_asset)));
 RETURN result;
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.stock_suggestion_resolve(p_token bytea,p_id uuid,p_action text,p_key text,p_version integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; g mirv_agent.stock_suggestions%ROWTYPE; role_name text; fp bytea;
  prior mirv_agent.agent_requests%ROWTYPE; result jsonb; obs mirv_agent.observations%ROWTYPE;
  stock_item mirv_inv.stock_items%ROWTYPE; host_asset mirv_inv.assets%ROWTYPE;
  inv_result jsonb; asset_id uuid; host_id uuid; host_ver integer; fields jsonb; today text;
  balance numeric; serial_now text; valid boolean:=true; stale_reason text:='';
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_action IS NULL OR p_action NOT IN ('confirm','reject') OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
  OR p_version IS NULL OR p_version NOT BETWEEN 0 AND 2147483646 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO g FROM mirv_agent.stock_suggestions WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,g.org_id);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF EXISTS(SELECT 1 FROM mirv.organizations WHERE id=g.org_id AND archived_at IS NOT NULL) THEN
  RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.stock_suggestion.resolve',p_id,p_action,p_version)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.stock_suggestion.resolve' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF p_version>0 AND g.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF g.status<>'suggested' THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 IF p_action='reject' THEN
  UPDATE mirv_agent.stock_suggestions SET status='rejected',version=version+1,updated_at=clock_timestamp(),
   resolved_by=actor,resolved_at=clock_timestamp() WHERE id=p_id RETURNING * INTO g;
  result:=jsonb_build_object('id',g.id,'org_id',g.org_id,'observation_id',g.observation_id,
   'status',g.status,'version',g.version,'resolved_by',g.resolved_by,'resolved_at',g.resolved_at);
  INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
  VALUES('user',actor,g.org_id,'agent.stock_suggestion.resolve',p_key,fp,result);
  PERFORM mirv_agent.record_event(g.org_id,NULL,'user',actor,'agent.stock_suggestion.reject','agent_stock_suggestion',p_id,'{}');
  PERFORM mirv_agent.record_audit(g.org_id,'user',actor,'agent.stock_suggestion.reject','agent_stock_suggestion',p_id,'{}');
  RETURN result;
 END IF;
 SELECT * INTO obs FROM mirv_agent.observations WHERE id=g.observation_id AND org_id=g.org_id FOR UPDATE;
 IF NOT FOUND THEN valid:=false; stale_reason:='observation_missing';
 ELSIF obs.entity_kind<>'component' OR obs.match_state<>'unmatched' OR obs.manual_action<>'' THEN
  valid:=false; stale_reason:='observation_changed';
 ELSE
  SELECT min(i.value_normalized) INTO serial_now FROM mirv_agent.observation_identifiers i
   WHERE i.observation_id=obs.id AND i.org_id=g.org_id AND i.kind='serial' AND i.strength='strong'
    AND i.value_normalized<>'';
  IF coalesce(serial_now,'')='' OR serial_now<>g.serial_normalized THEN
   valid:=false; stale_reason:='serial_changed';
  END IF;
  IF valid THEN
   IF g.candidate_stock_item_id IS NULL THEN
    valid:=false; stale_reason:='stock_candidate_missing';
   ELSE
    SELECT * INTO stock_item FROM mirv_inv.stock_items
     WHERE id=g.candidate_stock_item_id AND org_id=g.org_id AND archived_at IS NULL AND unit='piece' FOR UPDATE;
    IF NOT FOUND THEN valid:=false; stale_reason:='stock_item_unavailable';
    ELSE
     SELECT coalesce(sum(quantity),0) INTO balance FROM mirv_inv.stock_lots WHERE item_id=stock_item.id;
     IF balance<1 THEN valid:=false; stale_reason:='insufficient_stock';
     ELSIF NOT EXISTS(SELECT 1 FROM unnest(ARRAY[obs.facts->>'model',obs.facts->>'name',obs.facts->>'part_number']) v
      WHERE mirv_agent.normalize_text_key(v)<>''
       AND mirv_agent.normalize_text_key(v)=mirv_agent.normalize_text_key(stock_item.name)) THEN
      valid:=false; stale_reason:='stock_match_changed';
     END IF;
    END IF;
   END IF;
  END IF;
  IF valid AND g.candidate_asset_id IS NOT NULL THEN
   SELECT * INTO host_asset FROM mirv_inv.assets
    WHERE id=g.candidate_asset_id AND org_id=g.org_id AND archived_at IS NULL
     AND disposition='retained' AND kind IN ('server','pc','network','peripheral') FOR UPDATE;
   IF NOT FOUND THEN
    valid:=false; stale_reason:='host_unavailable';
   ELSIF NOT EXISTS (
    SELECT 1 FROM mirv_agent.observations s
    JOIN mirv_agent.observation_assets sm ON sm.observation_id=s.id AND sm.org_id=s.org_id AND sm.removed_at IS NULL
    JOIN mirv_inv.assets sa ON sa.id=sm.asset_id AND sa.org_id=s.org_id AND sa.archived_at IS NULL
     AND sa.disposition='retained' AND sa.kind IN ('server','pc','network','peripheral')
    WHERE s.org_id=g.org_id AND s.entity_kind='system'
     AND s.agent_id IS NOT DISTINCT FROM obs.agent_id
     AND s.last_snapshot_id=obs.last_snapshot_id
     AND s.match_state='matched'
     AND sm.asset_id=g.candidate_asset_id
   ) THEN
    valid:=false; stale_reason:='host_binding_changed';
   END IF;
  END IF;
 END IF;
 IF NOT valid THEN
  UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp(),
   details=coalesce(details,'{}'::jsonb)||jsonb_build_object('stale_reason',stale_reason),
   resolved_by=NULL,resolved_at=NULL WHERE id=g.id RETURNING * INTO g;
  result:=jsonb_build_object('id',g.id,'org_id',g.org_id,'observation_id',g.observation_id,
   'status','stale','version',g.version,'resolved_by',NULL,'resolved_at',NULL,'stale_reason',stale_reason);
  INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
  VALUES('user',actor,g.org_id,'agent.stock_suggestion.resolve',p_key,fp,result);
  PERFORM mirv_agent.record_event(g.org_id,NULL,'system',NULL,'agent.stock_suggestion.stale','agent_stock_suggestion',p_id,
   jsonb_build_object('reason',stale_reason));
  PERFORM mirv_agent.record_audit(g.org_id,'system',NULL,'agent.stock_suggestion.stale','agent_stock_suggestion',p_id,
   jsonb_build_object('reason',stale_reason));
  RETURN result;
 END IF;
 host_id:=NULL; host_ver:=NULL;
 IF g.candidate_asset_id IS NOT NULL THEN host_id:=host_asset.id; host_ver:=host_asset.version; END IF;
 today:=to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD');
 fields:=jsonb_build_object('quantity','1','date',today,
  'serial_number',left(g.serial_normalized,128),
  'notes','Confirmed stock suggestion for discovered device');
 IF host_id IS NOT NULL THEN
  fields:=fields||jsonb_build_object('host_id',host_id::text,'host_version',host_ver::text);
 END IF;
 inv_result:=mirv_inv.stock_write(p_token,g.org_id,stock_item.id,stock_item.version,p_key,'extract',fields);
 asset_id:=nullif(inv_result->>'asset_id','')::uuid;
 IF asset_id IS NULL THEN RAISE EXCEPTION 'stock extraction failed' USING ERRCODE='M0014'; END IF;
 UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
  WHERE observation_id=g.observation_id AND removed_at IS NULL;
 INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence,created_by)
 VALUES(g.org_id,g.observation_id,asset_id,'manual',
  jsonb_build_object('actor_id',actor,'action','stock_suggestion_confirm','suggestion_id',g.id,
   'stock_item_id',stock_item.id,'stock_event_id',inv_result->>'event_id'),actor);
 UPDATE mirv_agent.observations SET match_state='matched',manual_action='linked',version=version+1 WHERE id=obs.id;
 UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
  WHERE org_id=g.org_id AND observation_id=g.observation_id AND status='suggested' AND id<>g.id;
 UPDATE mirv_agent.stock_suggestions SET status='confirmed',
  details=coalesce(details,'{}'::jsonb)||jsonb_build_object('asset_id',asset_id,
   'stock_item_id',stock_item.id,'stock_event_id',inv_result->>'event_id'),
  version=version+1,updated_at=clock_timestamp(),resolved_by=actor,resolved_at=clock_timestamp()
  WHERE id=g.id RETURNING * INTO g;
 result:=jsonb_build_object('id',g.id,'org_id',g.org_id,'observation_id',g.observation_id,
  'status','confirmed','version',g.version,'resolved_by',g.resolved_by,'resolved_at',g.resolved_at,
  'asset_id',asset_id,'stock_item_id',stock_item.id,'stock_event_id',inv_result->>'event_id');
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,g.org_id,'agent.stock_suggestion.resolve',p_key,fp,result);
 PERFORM mirv_agent.record_event(g.org_id,NULL,'user',actor,'agent.stock_suggestion.confirm','agent_stock_suggestion',p_id,
  jsonb_build_object('asset_id',asset_id,'stock_item_id',stock_item.id));
 PERFORM mirv_agent.record_audit(g.org_id,'user',actor,'agent.stock_suggestion.confirm','agent_stock_suggestion',p_id,
  jsonb_build_object('asset_id',asset_id,'stock_item_id',stock_item.id));
 RETURN result;
 END
$$;

REVOKE ALL ON FUNCTION mirv_agent.asset_type_matches(uuid,text),
 mirv_agent.asset_candidates(uuid,uuid),mirv_agent.strong_match_summary(uuid,uuid),
 mirv_agent.primary_components_for_system(uuid),
 mirv_inv.primary_inventory(text,uuid,uuid,uuid,jsonb,jsonb),
 mirv_agent.apply_primary_result(uuid,uuid,uuid,text,uuid,jsonb,text,text),
 mirv_agent.process_observations(uuid,uuid,uuid,jsonb) FROM PUBLIC,mirv_runtime;
