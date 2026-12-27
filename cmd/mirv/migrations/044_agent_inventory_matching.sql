-- TMS #222: Inventory matching, manual resolution, discrepancy history and
-- warehouse suggestions. Reuses the existing mirv_agent observation tables and
-- Inventory lifecycle transactions; discovered facts stay in mirv_agent and
-- accounting cards stay in mirv_inv. No implicit Inventory write-off/movement.
ALTER TABLE mirv_agent.observations ADD COLUMN identity_key text NOT NULL DEFAULT '';
ALTER TABLE mirv_agent.observations ADD COLUMN manual_action text NOT NULL DEFAULT ''
 CHECK(manual_action IN ('','linked','created','ignored','unlinked'));
CREATE INDEX agent_observations_identity ON mirv_agent.observations(org_id,agent_id,identity_key)
 WHERE agent_id IS NOT NULL AND identity_key<>'';

-- Inventory purge/transfer must never cascade into or be blocked by agent
-- references. Links are scoped in read functions and cleaned by the trigger.
ALTER TABLE mirv_agent.observation_assets ALTER COLUMN asset_id DROP NOT NULL;
ALTER TABLE mirv_agent.observation_assets DROP CONSTRAINT IF EXISTS observation_assets_asset_id_fkey;
ALTER TABLE mirv_agent.observation_assets ADD CONSTRAINT observation_assets_asset_id_fkey
 FOREIGN KEY(asset_id) REFERENCES mirv_inv.assets(id) ON DELETE SET NULL;
ALTER TABLE mirv_agent.discrepancies DROP CONSTRAINT IF EXISTS discrepancies_asset_id_fkey;
ALTER TABLE mirv_agent.discrepancies ADD CONSTRAINT discrepancies_asset_id_fkey
 FOREIGN KEY(asset_id) REFERENCES mirv_inv.assets(id) ON DELETE SET NULL;
ALTER TABLE mirv_agent.stock_suggestions DROP CONSTRAINT IF EXISTS stock_suggestions_candidate_asset_id_fkey;
ALTER TABLE mirv_agent.stock_suggestions ADD CONSTRAINT stock_suggestions_candidate_asset_id_fkey
 FOREIGN KEY(candidate_asset_id) REFERENCES mirv_inv.assets(id) ON DELETE SET NULL;
ALTER TABLE mirv_agent.stock_suggestions DROP CONSTRAINT IF EXISTS stock_suggestions_candidate_stock_item_id_fkey;
ALTER TABLE mirv_agent.stock_suggestions ADD CONSTRAINT stock_suggestions_candidate_stock_item_id_fkey
 FOREIGN KEY(candidate_stock_item_id) REFERENCES mirv_inv.stock_items(id) ON DELETE SET NULL;

CREATE FUNCTION mirv_agent.placeholder_identifier(p_text text) RETURNS boolean
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT CASE
  WHEN p_text IS NULL THEN true
  ELSE upper(btrim(p_text))='' OR upper(btrim(p_text)) IN (
   'TO BE FILLED BY O.E.M.','TO BE FILLED BY O.E.M','TO BE FILLED BY OEM','FILL BY OEM',
   'DEFAULT STRING','DEFAULTSTRING','NONE','N/A','NA','UNKNOWN','NOT SPECIFIED','NOT AVAILABLE',
   'SYSTEM SERIAL NUMBER','CHASSIS SERIAL NUMBER','BASE BOARD SERIAL NUMBER','BASEBOARD SERIAL NUMBER',
   '0','NO ASSET TAG','ASSET TAG','INVALID','NOT APPLICABLE','OEM','DEFAULT','UNAVAILABLE',
   'NOT PRESENT','SYSTEM SERIAL')
   OR COALESCE(regexp_replace(lower(p_text),'[^a-z0-9]','','g'),'')=''
   OR regexp_replace(lower(p_text),'[^a-z0-9]','','g') IN (
    'tobefilledbyoem','defaultstring','none','na','unknown','notspecified','notavailable',
    'systemserialnumber','chassisserialnumber','baseboardserialnumber','0','noassettag',
    'assettag','invalid','notapplicable','oem','default','unavailable','notpresent','systemserial')
   OR (length(regexp_replace(lower(p_text),'[^a-z0-9]','','g'))>=8 AND btrim(regexp_replace(lower(p_text),'[^a-z0-9]','','g'),'0')='')
   OR (length(regexp_replace(lower(p_text),'[^a-z0-9]','','g'))>=32 AND btrim(regexp_replace(lower(p_text),'[^a-z0-9]','','g'),'f')='')
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.normalize_value(p_text text) RETURNS text
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT lower(regexp_replace(coalesce(p_text,''),'[^A-Za-z0-9]','','g'))
$$;

CREATE OR REPLACE FUNCTION mirv_agent.asset_candidates(p_org uuid,p_obs uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT coalesce(jsonb_agg(jsonb_build_object('asset_id',a.id,'name',a.name,'inventory_number',a.inventory_number,
  'serial_number',a.serial_number,'accounting',a.accounting,'archived_at',a.archived_at) ORDER BY a.name,a.id),'[]'::jsonb)
 FROM mirv_inv.assets a
 WHERE a.org_id=p_org AND a.archived_at IS NULL
 AND (
  EXISTS (
   SELECT 1 FROM mirv_agent.observation_identifiers i
   WHERE i.observation_id=p_obs AND i.org_id=p_org AND i.strength='strong'
    AND i.value_normalized<>'' AND NOT mirv_agent.placeholder_identifier(i.value_normalized)
    AND (
     (a.serial_number<>'' AND NOT mirv_agent.placeholder_identifier(a.serial_number)
      AND mirv_agent.normalize_value(a.serial_number)=i.value_normalized)
     OR (a.inventory_number<>'' AND NOT mirv_agent.placeholder_identifier(a.inventory_number)
      AND mirv_agent.normalize_value(a.inventory_number)=i.value_normalized)
    )
  )
  OR EXISTS (
   SELECT 1 FROM mirv_agent.observation_identifiers i
   WHERE i.observation_id=p_obs AND i.org_id=p_org AND i.strength='weak'
    AND i.kind IN ('hostname','name') AND i.value_normalized<>''
    AND i.value_normalized=mirv_agent.normalize_value(a.name)
  )
 )
$$;

CREATE FUNCTION mirv_agent.strong_match_summary(p_org uuid,p_obs uuid) RETURNS jsonb
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE multi boolean:=false; assets jsonb:='[]'::jsonb;
 BEGIN
 WITH ids AS (
  SELECT DISTINCT i.kind,i.value_normalized
  FROM mirv_agent.observation_identifiers i
  WHERE i.observation_id=p_obs AND i.org_id=p_org AND i.strength='strong'
   AND i.value_normalized<>'' AND NOT mirv_agent.placeholder_identifier(i.value_normalized)
 ),
 matches AS (
  SELECT ids.kind,ids.value_normalized,array_agg(DISTINCT a.id ORDER BY a.id) AS asset_ids
  FROM ids
  JOIN mirv_inv.assets a ON a.org_id=p_org AND a.archived_at IS NULL
   AND (
    (a.serial_number<>'' AND NOT mirv_agent.placeholder_identifier(a.serial_number)
     AND mirv_agent.normalize_value(a.serial_number)=ids.value_normalized)
    OR (a.inventory_number<>'' AND NOT mirv_agent.placeholder_identifier(a.inventory_number)
     AND mirv_agent.normalize_value(a.inventory_number)=ids.value_normalized)
   )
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

CREATE FUNCTION mirv_agent.observation_identity(p_kind text,p_facts jsonb,p_identifiers jsonb) RETURNS text
 LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog AS $$
 DECLARE candidate text; natural_key text;
 BEGIN
 IF p_kind='system' THEN RETURN 'system'; END IF;
 SELECT x.kind||':'||mirv_agent.normalize_value(x.value) INTO candidate
 FROM jsonb_to_recordset(coalesce(p_identifiers,'[]'::jsonb)) AS x(kind text,value text,strength text)
 WHERE x.strength='strong' AND x.kind IN ('serial','asset_tag','uuid')
  AND x.value IS NOT NULL AND NOT mirv_agent.placeholder_identifier(x.value)
 ORDER BY CASE x.kind WHEN 'serial' THEN 0 WHEN 'asset_tag' THEN 1 ELSE 2 END,
  x.kind,mirv_agent.normalize_value(x.value)
 LIMIT 1;
 IF coalesce(candidate,'')<>'' THEN RETURN 'component:'||candidate; END IF;
 natural_key:=concat_ws('|',p_facts->>'component',p_facts->>'locator',p_facts->>'socket',p_facts->>'bank',
  p_facts->>'name',p_facts->>'pci_id',p_facts->>'part_number',p_facts->>'model',p_facts->>'edid_hash',
  p_facts->>'connector',p_facts->>'mac',p_facts->>'permanent_mac',p_facts->>'vid',p_facts->>'pid');
 RETURN 'component:nat:'||md5(natural_key);
 END
$$;
UPDATE mirv_agent.observations o SET identity_key=mirv_agent.observation_identity(o.entity_kind,o.facts,
 (SELECT coalesce(jsonb_agg(jsonb_build_object('kind',i.kind,'value',i.value_normalized,'strength',i.strength) ORDER BY i.kind,i.value_normalized),'[]'::jsonb)
  FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id))
WHERE o.identity_key='';

CREATE OR REPLACE FUNCTION mirv_agent.process_observations(p_org uuid,p_agent uuid,p_snapshot uuid,p_observations jsonb)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE item record; ident record; obs_id uuid; existing_obs mirv_agent.observations%ROWTYPE;
  okey text; norm text; match_summary jsonb; active_asset uuid; active_name text; strong_serial text;
  prev_snapshot uuid; prev_obs jsonb:='[]'::jsonb; cur_snapshot_summary jsonb; prev_snapshot_summary jsonb;
  hostname text; disc_id uuid; host_asset uuid; stock_id uuid; stock_name text; stock_qty text;
  skip_diff boolean:=false; rr record;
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
  okey:=mirv_agent.observation_identity(item.kind,item.facts,item.identifiers);
  obs_id:=NULL;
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
   IF mirv_agent.placeholder_identifier(ident.value) THEN CONTINUE; END IF;
   norm:=mirv_agent.normalize_value(ident.value);
   IF norm='' OR mirv_agent.placeholder_identifier(norm) THEN CONTINUE; END IF;
   INSERT INTO mirv_agent.observation_identifiers(observation_id,org_id,kind,value_normalized,strength,source_key)
   VALUES(obs_id,p_org,ident.kind,norm,ident.strength,coalesce(ident.source_key,''))
   ON CONFLICT DO NOTHING;
  END LOOP;
  SELECT * INTO existing_obs FROM mirv_agent.observations WHERE id=obs_id;
  -- A new changed snapshot reopens previously ignored/unlinked observations;
  -- explicit manual links/created cards remain linked while active.
  IF existing_obs.manual_action IN ('ignored','unlinked') THEN
   UPDATE mirv_agent.observations SET manual_action='' WHERE id=obs_id;
   existing_obs.manual_action:='';
  END IF;
  active_asset:=NULL;
  IF existing_obs.manual_action IN ('linked','created') THEN
   SELECT m.asset_id INTO active_asset FROM mirv_agent.observation_assets m
    JOIN mirv_inv.assets a ON a.id=m.asset_id AND a.org_id=p_org AND a.archived_at IS NULL AND a.disposition='retained'
    WHERE m.observation_id=obs_id AND m.org_id=p_org AND m.removed_at IS NULL AND m.match_type='manual'
    ORDER BY m.created_at DESC LIMIT 1;
   IF active_asset IS NOT NULL THEN
    UPDATE mirv_agent.observations SET match_state='matched' WHERE id=obs_id;
   ELSE
    UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp() WHERE observation_id=obs_id AND removed_at IS NULL;
    UPDATE mirv_agent.observations SET match_state='unmatched',manual_action='' WHERE id=obs_id;
    existing_obs.manual_action:='';
   END IF;
  END IF;
  IF existing_obs.manual_action IN ('linked','created') THEN
   NULL;
  ELSE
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
 -- Suggestions are only generated for unmatched current observations. A card
 -- is never created or moved here; confirmation later calls Inventory lifecycle.
 UPDATE mirv_agent.stock_suggestions g SET status='stale',version=g.version+1,updated_at=clock_timestamp()
 FROM mirv_agent.observations o
 WHERE g.org_id=p_org AND g.observation_id=o.id AND g.status='suggested'
  AND o.org_id=p_org AND o.last_snapshot_id=p_snapshot AND o.match_state<>'unmatched';
 SELECT m.asset_id INTO host_asset FROM mirv_agent.observations o
  JOIN mirv_agent.observation_assets m ON m.observation_id=o.id AND m.org_id=o.org_id AND m.removed_at IS NULL
  JOIN mirv_inv.assets a ON a.id=m.asset_id AND a.org_id=o.org_id AND a.archived_at IS NULL
  WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM p_agent AND o.last_snapshot_id=p_snapshot
   AND o.entity_kind='system' AND o.match_state='matched'
  ORDER BY o.first_seen_at DESC,o.id DESC LIMIT 1;
 FOR rr IN SELECT o.id,o.entity_kind,o.facts FROM mirv_agent.observations o
   WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM p_agent AND o.last_snapshot_id=p_snapshot
    AND o.match_state='unmatched' AND o.manual_action<>'ignored' LOOP
  SELECT i.value_normalized INTO strong_serial FROM mirv_agent.observation_identifiers i
   WHERE i.observation_id=rr.id AND i.org_id=p_org AND i.strength='strong' AND i.kind='serial'
   ORDER BY i.value_normalized LIMIT 1;
  IF coalesce(strong_serial,'')<>'' THEN
   IF NOT EXISTS(SELECT 1 FROM mirv_agent.stock_suggestions g
     WHERE g.org_id=p_org AND g.observation_id=rr.id AND g.status IN ('suggested','confirmed','rejected')) THEN
    stock_id:=NULL; stock_name:=NULL; stock_qty:=NULL;
    IF rr.entity_kind='component' THEN
     SELECT si.id,si.name,coalesce((SELECT sum(l.quantity) FROM mirv_inv.stock_lots l WHERE l.item_id=si.id),0)::text
      INTO stock_id,stock_name,stock_qty
      FROM mirv_inv.stock_items si
      WHERE si.org_id=p_org AND si.archived_at IS NULL AND si.unit='piece'
       AND coalesce((SELECT sum(l.quantity) FROM mirv_inv.stock_lots l WHERE l.item_id=si.id),0)>0
      ORDER BY CASE
        WHEN lower(btrim(si.name))=lower(btrim(coalesce(rr.facts->>'model',rr.facts->>'name',''))) THEN 0
        WHEN lower(si.name) LIKE '%'||lower(coalesce(rr.facts->>'component',''))||'%'
          OR lower(btrim(coalesce(rr.facts->>'model',rr.facts->>'name',''))) LIKE '%'||lower(btrim(si.name))||'%' THEN 1
        ELSE 2 END,si.name,si.id LIMIT 1;
    END IF;
    INSERT INTO mirv_agent.stock_suggestions(org_id,observation_id,serial_normalized,candidate_asset_id,candidate_stock_item_id,details)
    VALUES(p_org,rr.id,left(strong_serial,512),
     CASE WHEN rr.entity_kind='component' THEN host_asset END,stock_id,
     jsonb_build_object('reason',CASE WHEN stock_id IS NOT NULL THEN 'warehouse_component' ELSE 'unmatched_strong_identifier' END,
      'component',rr.facts->>'component','hostname',coalesce(rr.facts->>'hostname',rr.facts->>'name','')));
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
   -- Material component fact changes on the same identity are recorded as
   -- discrepancy history too; volatile snapshot metadata is not in facts.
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
CREATE FUNCTION mirv_agent.apply_auto_create(p_org uuid,p_snapshot uuid,p_agent uuid,p_imported uuid,p_source text,p_sample uuid)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE auto_create boolean:=false; actor uuid; temp_token bytea; obs record; summary jsonb;
  asset uuid; fields jsonb; serial text; uuid_val text; tag text; created jsonb; strong_exists boolean;
  key text; idx integer:=0;
 BEGIN
 SELECT coalesce(auto_create_unrecorded,false) INTO auto_create FROM mirv_agent.agent_policies WHERE org_id=p_org;
 IF NOT coalesce(auto_create,false) THEN RETURN; END IF;
 IF p_imported IS NOT NULL THEN
  actor:=p_imported;
 ELSE
  SELECT rk.created_by INTO actor FROM mirv_agent.agents a
   JOIN mirv_agent.registration_keys rk ON rk.id=a.created_by_key_id
   WHERE a.id=p_agent AND a.org_id=p_org;
  IF actor IS NULL OR coalesce(mirv_dir.org_role(actor,p_org),'') NOT IN ('owner','admin','editor')
   OR NOT EXISTS(SELECT 1 FROM mirv_auth.credentials c JOIN mirv.users u ON u.id=c.user_id
     WHERE c.user_id=actor AND NOT u.disabled)
  THEN
   SELECT m.user_id INTO actor FROM mirv.memberships m
    JOIN mirv_auth.credentials c ON c.user_id=m.user_id
    JOIN mirv.users u ON u.id=m.user_id
    WHERE m.org_id=p_org AND m.role IN ('owner','admin','editor') AND NOT u.disabled
    ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END,m.created_at,m.user_id LIMIT 1;
  END IF;
 END IF;
 IF actor IS NULL OR coalesce(mirv_dir.org_role(actor,p_org),'') NOT IN ('owner','admin','editor') THEN RETURN; END IF;
 temp_token:=sha256(convert_to(gen_random_uuid()::text||gen_random_uuid()::text||p_sample::text,'UTF8'));
 INSERT INTO mirv_auth.sessions(token_hash,user_id,expires_at)
 VALUES(temp_token,actor,clock_timestamp()+interval '5 minutes');
 FOR obs IN SELECT o.id,o.facts FROM mirv_agent.observations o
   WHERE o.org_id=p_org AND o.last_snapshot_id=p_snapshot AND o.entity_kind='system'
    AND o.match_state='unmatched' AND o.manual_action=''
   ORDER BY o.id LIMIT 500 LOOP
  strong_exists:=EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
   WHERE i.observation_id=obs.id AND i.org_id=p_org AND i.strength='strong'
    AND i.value_normalized<>'' AND NOT mirv_agent.placeholder_identifier(i.value_normalized));
  IF NOT strong_exists THEN CONTINUE; END IF;
  summary:=mirv_agent.strong_match_summary(p_org,obs.id);
  IF summary->>'state'='matched' THEN
   asset:=(summary->'asset_ids'->>0)::uuid;
   INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence)
   VALUES(p_org,obs.id,asset,'auto_strong',jsonb_build_object('reason','recheck_existing_strong'));
   UPDATE mirv_agent.observations SET match_state='matched',version=version+1 WHERE id=obs.id;
   UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
    WHERE org_id=p_org AND observation_id=obs.id AND status='suggested';
   CONTINUE;
  ELSIF summary->>'state' IN ('ambiguous','conflict') THEN
   UPDATE mirv_agent.observations SET match_state=summary->>'state',version=version+1 WHERE id=obs.id;
   CONTINUE;
  END IF;
  SELECT min(i.value_normalized) FILTER(WHERE i.kind='serial'),
         min(i.value_normalized) FILTER(WHERE i.kind='uuid'),
         min(i.value_normalized) FILTER(WHERE i.kind='asset_tag')
   INTO serial,uuid_val,tag
   FROM mirv_agent.observation_identifiers i
   WHERE i.observation_id=obs.id AND i.org_id=p_org AND i.strength='strong'
    AND i.kind IN ('serial','uuid','asset_tag')
    AND i.value_normalized<>'' AND NOT mirv_agent.placeholder_identifier(i.value_normalized);
  IF coalesce(serial,'')='' AND coalesce(uuid_val,'')='' AND coalesce(tag,'')='' THEN CONTINUE; END IF;
  -- Recheck after taking the row; the advisory transaction lock and this
  -- query keep concurrent observations from creating duplicate cards.
  IF EXISTS(SELECT 1 FROM mirv_agent.observation_assets m
    WHERE m.observation_id=obs.id AND m.org_id=p_org AND m.removed_at IS NULL) THEN CONTINUE; END IF;
  idx:=idx+1;
  key:=left('auto:'||p_sample::text||':'||substr(md5(obs.id::text),1,16)||':'||idx::text,128);
  fields:=jsonb_build_object(
   'name',left(coalesce(obs.facts->>'hostname',obs.facts->>'name','Observed device'),255),
   'kind','server',
   'serial_number',left(coalesce(serial,uuid_val,''),128),
   'inventory_number',left(coalesce(tag,''),128),
   'accounting','unrecorded',
   'notes',CASE WHEN p_source='offline' THEN 'Created from offline agent import'
                ELSE 'Created from discovered agent device' END);
  created:=mirv_inv.write(temp_token,p_org,NULL,'create',0,key,fields);
  asset:=nullif(created->>'id','')::uuid;
  IF asset IS NOT NULL THEN
   INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence,created_by)
   VALUES(p_org,obs.id,asset,'auto_strong',
    jsonb_build_object('reason','policy_auto_create','imported',p_source='offline'),actor);
   UPDATE mirv_agent.observations SET match_state='matched',version=version+1 WHERE id=obs.id;
   UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
    WHERE org_id=p_org AND observation_id=obs.id AND status='suggested';
   PERFORM mirv_agent.record_event(p_org,p_agent,CASE WHEN p_source='agent' THEN 'agent' ELSE 'user' END,
    actor,'agent.discovered.auto_create','agent_observation',obs.id,
    jsonb_build_object('asset_id',asset,'source',p_source));
   PERFORM mirv_agent.record_audit(p_org,CASE WHEN p_source='agent' THEN 'agent' ELSE 'user' END,
    actor,'agent.discovered.auto_create','agent_observation',obs.id,jsonb_build_object('asset_id',asset,'source',p_source));
  END IF;
 END LOOP;
 DELETE FROM mirv_auth.sessions WHERE token_hash=temp_token;
 END
$$;
CREATE OR REPLACE FUNCTION mirv_agent.store_snapshot(p_org uuid,p_agent uuid,p_imported uuid,p_source text,p_sample uuid,p_collected timestamptz,p_agent_version text,p_collector_version text,p_content bytea,p_state_sha256 bytea,p_payload bytea,p_payload_bytes integer,p_uncompressed integer,p_summary jsonb,p_observations jsonb)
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
 PERFORM mirv_agent.apply_auto_create(p_org,sid,p_agent,p_imported,p_source,p_sample);
 result:=jsonb_build_object('sample_id',p_sample,'status','accepted','snapshot_id',sid,'received_at',clock_timestamp(),'changed',true);
 PERFORM mirv_agent.record_event(p_org,p_agent,CASE WHEN p_source='agent' THEN 'agent' ELSE 'user' END,coalesce(p_agent,p_imported),'snapshot.received','agent_snapshot',sid,
  jsonb_build_object('sample_id',p_sample,'bytes',p_uncompressed,'sha256',encode(p_content,'hex'),'observations',jsonb_array_length(p_observations)));
 RETURN result;
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.import_preview(p_token bytea,p_org uuid,p_sample uuid,p_content bytea,p_strong jsonb)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; role_name text; archived timestamptz; existing mirv_agent.snapshots%ROWTYPE; duplicate boolean:=false; conflict boolean:=false; candidates jsonb;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 role_name:=mirv_dir.org_role(actor,p_org);
 IF actor IS NULL OR role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_sample IS NULL OR p_content IS NULL OR octet_length(p_content)<>32 OR p_strong IS NULL OR jsonb_typeof(p_strong)<>'array' OR jsonb_array_length(p_strong)>256
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT archived_at INTO archived FROM mirv.organizations WHERE id=p_org;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF archived IS NOT NULL THEN RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030'; END IF;
 SELECT * INTO existing FROM mirv_agent.snapshots WHERE org_id=p_org AND sample_id=p_sample;
 IF FOUND THEN
  duplicate:=(existing.content_sha256=p_content);
  conflict:=NOT duplicate;
 END IF;
 SELECT coalesce(jsonb_agg(jsonb_build_object('asset_id',a.id,'name',a.name,'serial_number',a.serial_number,'accounting',a.accounting) ORDER BY a.name,a.id),'[]'::jsonb) INTO candidates
 FROM mirv_inv.assets a
 WHERE a.org_id=p_org AND a.archived_at IS NULL AND EXISTS(
  SELECT 1 FROM jsonb_array_elements_text(p_strong) v
  WHERE v<>'' AND NOT mirv_agent.placeholder_identifier(v)
   AND ((a.serial_number<>'' AND NOT mirv_agent.placeholder_identifier(a.serial_number)
     AND mirv_agent.normalize_value(v)=mirv_agent.normalize_value(a.serial_number))
    OR (a.inventory_number<>'' AND NOT mirv_agent.placeholder_identifier(a.inventory_number)
     AND mirv_agent.normalize_value(v)=mirv_agent.normalize_value(a.inventory_number)))
 );
 RETURN jsonb_build_object('sample_id',p_sample,'content_sha256',encode(p_content,'hex'),'duplicate',duplicate,'conflict',conflict,'candidates',candidates);
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.import_snapshot(p_token bytea,p_org uuid,p_key text,p_sample uuid,p_collected timestamptz,p_agent_version text,p_collector_version text,p_content bytea,p_state_sha256 bytea,p_expected bytea,p_payload bytea,p_payload_bytes integer,p_uncompressed integer,p_summary jsonb,p_observations jsonb)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; role_name text; archived timestamptz; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; sid uuid;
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
CREATE OR REPLACE FUNCTION mirv_agent.discovered_list(p_token bytea,p_org uuid,p_match text,p_query text,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_match IS NULL OR p_match NOT IN ('','unmatched','matched','ambiguous','conflict','ignored')
 OR p_query IS NULL OR length(p_query)>255 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(jsonb_build_object(
   'id',o.id,'org_id',o.org_id,'entity_kind',o.entity_kind,'source',s.source,
   'agent_id',o.agent_id,'snapshot_id',o.last_snapshot_id,
   'hostname',coalesce(o.facts->>'hostname',o.facts->>'name',o.facts->>'model',o.facts->>'component',''),
   'facts',o.facts,'match_state',o.match_state,'manual_action',o.manual_action,'version',o.version,
   'first_seen_at',o.first_seen_at,'last_seen_at',o.last_seen_at,'collected_at',s.collected_at,
   'identifiers',(SELECT coalesce(jsonb_agg(jsonb_build_object('kind',i.kind,'value',i.value_normalized,'strength',i.strength,'source_key',i.source_key) ORDER BY i.strength DESC,i.kind,i.value_normalized),'[]'::jsonb) FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id),
   'strong_identifiers',(SELECT coalesce(jsonb_agg(jsonb_build_object('kind',i.kind,'value',i.value_normalized) ORDER BY i.kind,i.value_normalized),'[]'::jsonb) FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id AND i.strength='strong'),
   'candidate_asset_ids',(SELECT coalesce(jsonb_agg(x->>'asset_id' ORDER BY x->>'asset_id'),'[]'::jsonb) FROM jsonb_array_elements(mirv_agent.asset_candidates(o.org_id,o.id)) x),
   'matches',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',m.id,'asset_id',m.asset_id,'asset_name',a.name,'match_type',m.match_type,'created_at',m.created_at) ORDER BY m.created_at DESC),'[]'::jsonb) FROM mirv_agent.observation_assets m JOIN mirv_inv.assets a ON a.id=m.asset_id AND a.org_id=o.org_id AND a.archived_at IS NULL AND a.disposition='retained' WHERE m.observation_id=o.id AND m.org_id=o.org_id AND m.removed_at IS NULL)
  ) ORDER BY o.last_seen_at DESC,o.id),'[]'::jsonb)
 FROM (SELECT * FROM mirv_agent.observations o WHERE (p_org IS NULL OR o.org_id=p_org) AND mirv_dir.org_role(actor,o.org_id) IS NOT NULL
   AND (p_match='' OR o.match_state=p_match)
   AND (p_query='' OR strpos(lower(coalesce(o.facts::text,'')),lower(p_query))>0
     OR (mirv_agent.normalize_value(p_query)<>'' AND EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id AND i.value_normalized=mirv_agent.normalize_value(p_query)))
     OR EXISTS(SELECT 1 FROM mirv_agent.observation_assets m JOIN mirv_inv.assets a ON a.id=m.asset_id AND a.org_id=o.org_id WHERE m.observation_id=o.id AND m.removed_at IS NULL AND strpos(lower(a.name),lower(p_query))>0))
   ORDER BY o.last_seen_at DESC,o.id LIMIT 100 OFFSET p_offset) o
 JOIN mirv_agent.snapshots s ON s.id=o.last_snapshot_id);
 END
$$;
CREATE OR REPLACE FUNCTION mirv_agent.observation_json(p_id uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT jsonb_build_object('id',o.id,'org_id',o.org_id,'agent_id',o.agent_id,
  'snapshot_id',o.last_snapshot_id,'first_snapshot_id',o.snapshot_id,'entity_kind',o.entity_kind,
  'facts',o.facts,'match_state',o.match_state,'manual_action',o.manual_action,
  'version',o.version,'first_seen_at',o.first_seen_at,'last_seen_at',o.last_seen_at,
  'source',s.source,'snapshot_collected_at',s.collected_at,'snapshot_received_at',s.received_at,'snapshot_sample_id',s.sample_id,
  'identifiers',(SELECT coalesce(jsonb_agg(jsonb_build_object('kind',i.kind,'value',i.value_normalized,'strength',i.strength,'source_key',i.source_key) ORDER BY i.strength DESC,i.kind,i.value_normalized),'[]'::jsonb) FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id),
  'strong_identifiers',(SELECT coalesce(jsonb_agg(jsonb_build_object('kind',i.kind,'value',i.value_normalized) ORDER BY i.kind,i.value_normalized),'[]'::jsonb) FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id AND i.strength='strong'),
  'candidates',mirv_agent.asset_candidates(o.org_id,o.id),
  'matches',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',m.id,'asset_id',m.asset_id,'asset_name',a.name,'match_type',m.match_type,'evidence',m.evidence,'created_by',m.created_by,'created_at',m.created_at) ORDER BY m.created_at DESC),'[]'::jsonb) FROM mirv_agent.observation_assets m JOIN mirv_inv.assets a ON a.id=m.asset_id AND a.org_id=o.org_id AND a.archived_at IS NULL AND a.disposition='retained' WHERE m.observation_id=o.id AND m.org_id=o.org_id AND m.removed_at IS NULL),
  'discrepancies',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',d.id,'asset_id',CASE WHEN a.id IS NOT NULL THEN d.asset_id END,'kind',d.kind,'severity',d.severity,'status',d.status,'details',d.details,'version',d.version,'created_at',d.created_at) ORDER BY d.created_at DESC),'[]'::jsonb) FROM mirv_agent.discrepancies d LEFT JOIN mirv_inv.assets a ON a.id=d.asset_id AND a.org_id=o.org_id WHERE d.observation_id=o.id),
  'stock_suggestions',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',g.id,'status',g.status,'serial_normalized',g.serial_normalized,'candidate_asset_id',CASE WHEN a.id IS NOT NULL THEN g.candidate_asset_id END,'candidate_stock_item_id',CASE WHEN si.id IS NOT NULL THEN g.candidate_stock_item_id END,'candidate_stock_item_name',si.name,'version',g.version,'details',g.details) ORDER BY g.created_at DESC),'[]'::jsonb) FROM mirv_agent.stock_suggestions g LEFT JOIN mirv_inv.assets a ON a.id=g.candidate_asset_id AND a.org_id=o.org_id LEFT JOIN mirv_inv.stock_items si ON si.id=g.candidate_stock_item_id AND si.org_id=o.org_id WHERE g.observation_id=o.id))
 FROM mirv_agent.observations o JOIN mirv_agent.snapshots s ON s.id=o.last_snapshot_id WHERE o.id=p_id
$$;
CREATE OR REPLACE FUNCTION mirv_agent.discovered_detail(p_token bytea,p_id uuid)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; o mirv_agent.observations%ROWTYPE;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR p_id IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO o FROM mirv_agent.observations WHERE id=p_id;
 IF NOT FOUND OR mirv_dir.org_role(actor,o.org_id) IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 RETURN mirv_agent.observation_json(o.id);
 END
$$;
CREATE OR REPLACE FUNCTION mirv_agent.discovered_match(p_token bytea,p_id uuid,p_action text,p_asset uuid,p_key text,p_version integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; o mirv_agent.observations%ROWTYPE; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb;
  fields jsonb; created jsonb; asset uuid; serial text; tag text; summary jsonb; hostname text;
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
  RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030';
 END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.discovered.match',p_id,p_action,p_asset,p_version)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.discovered.match' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF p_version>0 AND o.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF p_action='link_existing' THEN
  IF NOT EXISTS(SELECT 1 FROM mirv_inv.assets a WHERE a.id=p_asset AND a.org_id=o.org_id AND a.archived_at IS NULL)
  THEN RAISE EXCEPTION 'asset not found' USING ERRCODE='M0010'; END IF;
  UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp() WHERE observation_id=p_id AND removed_at IS NULL;
  INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence,created_by)
  VALUES(o.org_id,p_id,p_asset,'manual',jsonb_build_object('actor_id',actor,'action','link_existing'),actor);
  UPDATE mirv_agent.observations SET match_state='matched',manual_action='linked',version=version+1 WHERE id=p_id;
  UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
   WHERE org_id=o.org_id AND observation_id=p_id AND status='suggested';
 ELSIF p_action='create_asset' THEN
  IF o.entity_kind<>'system' THEN RAISE EXCEPTION 'invalid observation kind' USING ERRCODE='M0014'; END IF;
  IF EXISTS(SELECT 1 FROM mirv_agent.observation_assets m WHERE m.observation_id=p_id AND m.removed_at IS NULL)
  THEN RAISE EXCEPTION 'already matched' USING ERRCODE='M0014'; END IF;
  summary:=mirv_agent.strong_match_summary(o.org_id,p_id);
  IF jsonb_array_length(coalesce(summary->'asset_ids','[]'::jsonb))>0 THEN
   RAISE EXCEPTION 'strong identifier conflict or existing candidate' USING ERRCODE='M0014';
  END IF;
  SELECT min(i.value_normalized) FILTER(WHERE i.kind='serial'),
         min(i.value_normalized) FILTER(WHERE i.kind='asset_tag')
   INTO serial,tag FROM mirv_agent.observation_identifiers i
   WHERE i.observation_id=p_id AND i.org_id=o.org_id AND i.strength='strong';
  hostname:=coalesce(o.facts->>'hostname',o.facts->>'name','Observed device');
  fields:=jsonb_build_object('name',left(hostname,255),'kind','server',
   'serial_number',left(coalesce(serial,''),128),'inventory_number',left(coalesce(tag,''),128),
   'accounting','unrecorded','notes','Created from discovered observation');
  created:=mirv_inv.write(p_token,o.org_id,NULL,'create',0,p_key,fields);
  asset:=nullif(created->>'id','')::uuid;
  IF asset IS NULL THEN RAISE EXCEPTION 'asset creation failed' USING ERRCODE='M0014'; END IF;
  UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp() WHERE observation_id=p_id AND removed_at IS NULL;
  INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence,created_by)
  VALUES(o.org_id,p_id,asset,'manual',jsonb_build_object('actor_id',actor,'action','create_asset','request_key',p_key),actor);
  UPDATE mirv_agent.observations SET match_state='matched',manual_action='created',version=version+1 WHERE id=p_id;
  UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
   WHERE org_id=o.org_id AND observation_id=p_id AND status='suggested';
 ELSIF p_action='ignore' THEN
  UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp() WHERE observation_id=p_id AND removed_at IS NULL;
  UPDATE mirv_agent.observations SET match_state='ignored',manual_action='ignored',version=version+1 WHERE id=p_id;
  UPDATE mirv_agent.stock_suggestions SET status='stale',version=version+1,updated_at=clock_timestamp()
   WHERE org_id=o.org_id AND observation_id=p_id AND status='suggested';
 ELSE
  UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp() WHERE observation_id=p_id AND removed_at IS NULL;
  UPDATE mirv_agent.observations SET match_state='unmatched',manual_action='unlinked',version=version+1 WHERE id=p_id;
 END IF;
 result:=mirv_agent.observation_json(p_id);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,o.org_id,'agent.discovered.match',p_key,fp,result);
 PERFORM mirv_agent.record_event(o.org_id,o.agent_id,'user',actor,'agent.discovered.'||p_action,'agent_observation',p_id,jsonb_build_object('asset_id',p_asset));
 PERFORM mirv_agent.record_audit(o.org_id,'user',actor,'agent.discovered.'||p_action,'agent_observation',p_id,jsonb_build_object('asset_id',p_asset));
 RETURN result;
 END
$$;
CREATE OR REPLACE FUNCTION mirv_agent.discrepancies_list(p_token bytea,p_org uuid,p_status text,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_status IS NULL OR p_status NOT IN ('','open','acknowledged','ignored') OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(jsonb_build_object(
  'id',d.id,'org_id',d.org_id,'observation_id',d.observation_id,
  'asset_id',CASE WHEN a.id IS NOT NULL THEN d.asset_id END,'asset_name',a.name,
  'snapshot_id',d.snapshot_id,'kind',d.kind,'severity',d.severity,'details',d.details,
  'status',d.status,'version',d.version,'created_at',d.created_at,'updated_at',d.updated_at,
  'resolved_by',d.resolved_by,'resolved_at',d.resolved_at,
  'hostname',coalesce(o.facts->>'hostname',o.facts->>'name',o.facts->>'component',''),
  'component',o.facts->>'component') ORDER BY d.created_at DESC,d.id),'[]'::jsonb)
 FROM (SELECT * FROM mirv_agent.discrepancies d WHERE (p_org IS NULL OR d.org_id=p_org) AND mirv_dir.org_role(actor,d.org_id) IS NOT NULL
   AND (p_status='' OR d.status=p_status) ORDER BY d.created_at DESC,d.id LIMIT 100 OFFSET p_offset) d
 LEFT JOIN mirv_inv.assets a ON a.id=d.asset_id AND a.org_id=d.org_id
 LEFT JOIN mirv_agent.observations o ON o.id=d.observation_id AND o.org_id=d.org_id);
 END
$$;
CREATE OR REPLACE FUNCTION mirv_agent.discrepancy_resolve(p_token bytea,p_id uuid,p_action text,p_key text,p_version integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; d mirv_agent.discrepancies%ROWTYPE; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; new_status text;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_action IS NULL OR p_action NOT IN ('acknowledge','ignore','open') OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
  OR p_version IS NULL OR p_version NOT BETWEEN 0 AND 2147483646 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO d FROM mirv_agent.discrepancies WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,d.org_id);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF EXISTS(SELECT 1 FROM mirv.organizations WHERE id=d.org_id AND archived_at IS NOT NULL) THEN
  RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030';
 END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.discrepancy.resolve',p_id,p_action,p_version)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.discrepancy.resolve' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF p_version>0 AND d.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 new_status:=CASE p_action WHEN 'acknowledge' THEN 'acknowledged' WHEN 'ignore' THEN 'ignored' ELSE 'open' END;
 UPDATE mirv_agent.discrepancies SET status=new_status,version=version+1,updated_at=clock_timestamp(),
  resolved_by=CASE WHEN new_status='open' THEN NULL ELSE actor END,resolved_at=CASE WHEN new_status='open' THEN NULL ELSE clock_timestamp() END WHERE id=p_id RETURNING * INTO d;
 result:=jsonb_build_object('id',d.id,'org_id',d.org_id,'status',d.status,'version',d.version,'resolved_by',d.resolved_by,'resolved_at',d.resolved_at);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,d.org_id,'agent.discrepancy.resolve',p_key,fp,result);
 PERFORM mirv_agent.record_event(d.org_id,NULL,'user',actor,'agent.discrepancy.'||p_action,'agent_discrepancy',p_id,'{}');
 PERFORM mirv_agent.record_audit(d.org_id,'user',actor,'agent.discrepancy.'||p_action,'agent_discrepancy',p_id,'{}');
 RETURN result;
 END
$$;
CREATE OR REPLACE FUNCTION mirv_agent.stock_suggestions_list(p_token bytea,p_org uuid,p_status text,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_status IS NULL OR p_status NOT IN ('','suggested','confirmed','rejected','stale') OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(jsonb_build_object(
  'id',g.id,'org_id',g.org_id,'observation_id',g.observation_id,'serial_normalized',g.serial_normalized,
  'candidate_asset_id',CASE WHEN a.id IS NOT NULL THEN g.candidate_asset_id END,'candidate_asset_name',a.name,
  'candidate_stock_item_id',CASE WHEN si.id IS NOT NULL THEN g.candidate_stock_item_id END,
  'candidate_stock_item_name',si.name,
  'candidate_quantity',CASE WHEN si.id IS NOT NULL THEN coalesce((SELECT sum(l.quantity) FROM mirv_inv.stock_lots l WHERE l.item_id=si.id),0)::text END,
  'status',g.status,'details',g.details,'version',g.version,'created_at',g.created_at,'updated_at',g.updated_at,
  'resolved_by',g.resolved_by,'resolved_at',g.resolved_at,
  'hostname',coalesce(o.facts->>'hostname',o.facts->>'name',o.facts->>'component',''),
  'component',o.facts->>'component') ORDER BY g.created_at DESC,g.id),'[]'::jsonb)
 FROM (SELECT * FROM mirv_agent.stock_suggestions g WHERE (p_org IS NULL OR g.org_id=p_org) AND mirv_dir.org_role(actor,g.org_id) IS NOT NULL
   AND (p_status='' OR g.status=p_status) ORDER BY g.created_at DESC,g.id LIMIT 100 OFFSET p_offset) g
 LEFT JOIN mirv_agent.observations o ON o.id=g.observation_id AND o.org_id=g.org_id
 LEFT JOIN mirv_inv.assets a ON a.id=g.candidate_asset_id AND a.org_id=g.org_id
 LEFT JOIN mirv_inv.stock_items si ON si.id=g.candidate_stock_item_id AND si.org_id=g.org_id);
 END
$$;
CREATE OR REPLACE FUNCTION mirv_agent.stock_suggestion_resolve(p_token bytea,p_id uuid,p_action text,p_key text,p_version integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; g mirv_agent.stock_suggestions%ROWTYPE; role_name text; fp bytea;
  prior mirv_agent.agent_requests%ROWTYPE; result jsonb; obs mirv_agent.observations%ROWTYPE;
  stock_item mirv_inv.stock_items%ROWTYPE; host_asset mirv_inv.assets%ROWTYPE;
  inv_result jsonb; asset_id uuid; host_id uuid; host_ver integer; fields jsonb; today text;
  balance numeric;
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
  RAISE EXCEPTION 'organization archived' USING ERRCODE='M0030';
 END IF;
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
 -- Confirm reuses the existing Inventory stock lifecycle transaction: one
 -- piece is extracted from a real lot (FIFO or selected) and optionally
 -- attached to the matched host. Nothing moves before this explicit call.
 IF g.candidate_stock_item_id IS NULL THEN RAISE EXCEPTION 'no stock candidate' USING ERRCODE='M0014'; END IF;
 SELECT * INTO obs FROM mirv_agent.observations WHERE id=g.observation_id AND org_id=g.org_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 SELECT * INTO stock_item FROM mirv_inv.stock_items
  WHERE id=g.candidate_stock_item_id AND org_id=g.org_id AND archived_at IS NULL AND unit='piece' FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'stock item unavailable' USING ERRCODE='M0014'; END IF;
 SELECT coalesce(sum(quantity),0) INTO balance FROM mirv_inv.stock_lots WHERE item_id=stock_item.id;
 IF balance<1 THEN RAISE EXCEPTION 'insufficient quantity' USING ERRCODE='M0028'; END IF;
 host_id:=NULL; host_ver:=NULL;
 IF obs.entity_kind='component' AND g.candidate_asset_id IS NOT NULL THEN
  SELECT * INTO host_asset FROM mirv_inv.assets
   WHERE id=g.candidate_asset_id AND org_id=g.org_id AND archived_at IS NULL
    AND disposition='retained' AND kind IN ('server','pc','network','peripheral') FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'host asset unavailable' USING ERRCODE='M0014'; END IF;
  host_id:=host_asset.id; host_ver:=host_asset.version;
 END IF;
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
  'status',g.status,'version',g.version,'resolved_by',g.resolved_by,'resolved_at',g.resolved_at,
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

CREATE FUNCTION mirv_agent.inventory_asset_guard() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE affected uuid;
 BEGIN
 IF TG_OP='DELETE' THEN
  FOR affected IN UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
   WHERE asset_id=OLD.id AND removed_at IS NULL RETURNING observation_id LOOP
   UPDATE mirv_agent.observations o SET match_state='unmatched',manual_action='',version=version+1
    WHERE o.id=affected AND NOT EXISTS(SELECT 1 FROM mirv_agent.observation_assets m WHERE m.observation_id=o.id AND m.removed_at IS NULL);
  END LOOP;
  RETURN OLD;
 END IF;
 IF NEW.org_id IS DISTINCT FROM OLD.org_id
  OR (NEW.archived_at IS NOT NULL AND OLD.archived_at IS NULL)
  OR NEW.disposition IS DISTINCT FROM OLD.disposition
 THEN
  FOR affected IN UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
   WHERE asset_id=OLD.id AND removed_at IS NULL RETURNING observation_id LOOP
   UPDATE mirv_agent.observations o SET match_state='unmatched',manual_action='',version=version+1
    WHERE o.id=affected AND NOT EXISTS(SELECT 1 FROM mirv_agent.observation_assets m WHERE m.observation_id=o.id AND m.removed_at IS NULL);
  END LOOP;
 END IF;
 RETURN NEW;
 END
$$;
CREATE TRIGGER mirv_agent_inventory_asset_update
 AFTER UPDATE OF org_id,archived_at,disposition ON mirv_inv.assets
 FOR EACH ROW EXECUTE FUNCTION mirv_agent.inventory_asset_guard();
CREATE TRIGGER mirv_agent_inventory_asset_delete
 BEFORE DELETE ON mirv_inv.assets
 FOR EACH ROW EXECUTE FUNCTION mirv_agent.inventory_asset_guard();

REVOKE ALL ON FUNCTION mirv_agent.placeholder_identifier(text),mirv_agent.strong_match_summary(uuid,uuid),
 mirv_agent.observation_identity(text,jsonb,jsonb),mirv_agent.apply_auto_create(uuid,uuid,uuid,uuid,text,uuid),
 mirv_agent.inventory_asset_guard(),mirv_agent.process_observations(uuid,uuid,uuid,jsonb),
 mirv_agent.asset_candidates(uuid,uuid),mirv_agent.normalize_value(text) FROM PUBLIC,mirv_runtime;
REVOKE ALL ON FUNCTION mirv_agent.store_snapshot(uuid,uuid,uuid,text,uuid,timestamptz,text,text,bytea,bytea,bytea,integer,integer,jsonb,jsonb),
 mirv_agent.import_preview(bytea,uuid,uuid,bytea,jsonb),
 mirv_agent.import_snapshot(bytea,uuid,text,uuid,timestamptz,text,text,bytea,bytea,bytea,bytea,integer,integer,jsonb,jsonb),
 mirv_agent.discovered_list(bytea,uuid,text,text,integer),mirv_agent.observation_json(uuid),
 mirv_agent.discovered_detail(bytea,uuid),mirv_agent.discovered_match(bytea,uuid,text,uuid,text,integer),
 mirv_agent.discrepancies_list(bytea,uuid,text,integer),mirv_agent.discrepancy_resolve(bytea,uuid,text,text,integer),
 mirv_agent.stock_suggestions_list(bytea,uuid,text,integer),mirv_agent.stock_suggestion_resolve(bytea,uuid,text,text,integer)
 FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.store_snapshot(uuid,uuid,uuid,text,uuid,timestamptz,text,text,bytea,bytea,bytea,integer,integer,jsonb,jsonb),
 mirv_agent.import_preview(bytea,uuid,uuid,bytea,jsonb),
 mirv_agent.import_snapshot(bytea,uuid,text,uuid,timestamptz,text,text,bytea,bytea,bytea,bytea,integer,integer,jsonb,jsonb),
 mirv_agent.discovered_list(bytea,uuid,text,text,integer),mirv_agent.observation_json(uuid),
 mirv_agent.discovered_detail(bytea,uuid),mirv_agent.discovered_match(bytea,uuid,text,uuid,text,integer),
 mirv_agent.discrepancies_list(bytea,uuid,text,integer),mirv_agent.discrepancy_resolve(bytea,uuid,text,text,integer),
 mirv_agent.stock_suggestions_list(bytea,uuid,text,integer),mirv_agent.stock_suggestion_resolve(bytea,uuid,text,text,integer)
 TO mirv_runtime;
