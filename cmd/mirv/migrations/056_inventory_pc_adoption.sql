-- TMS #380: practical first-inventory workflow for discovered PCs.
-- Reuses the existing Inventory lifecycle, matching, ACL, audit and
-- deduplication. No automatic stock movements or implicit cross-tenant data.
CREATE OR REPLACE FUNCTION mirv_agent.observation_is_virtual_nic(p_facts jsonb) RETURNS boolean
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT coalesce(p_facts->>'component','')='nic' AND (
  lower(coalesce(p_facts->>'virtual','')) IN ('true','1')
  OR lower(coalesce(p_facts->>'type','')) IN ('loopback','none')
  OR coalesce(lower(btrim(p_facts->>'name','')),'')='lo'
  OR coalesce(lower(btrim(p_facts->>'name','')),'')='loopback'
  OR coalesce(lower(btrim(p_facts->>'name','')),'') ~ '^(veth|docker|br-|virbr|vnet|tun|tap|wg|tailscale|zt|bond|team|vlan|vxlan|dummy|cni|flannel|calico|cilium|kube|podman|lxcbr|lxdbr|isatap|teredo|pseudo|vethernet|vmware|vbox|hyper-v|wsl)'
  OR coalesce(lower(btrim(p_facts->>'name','')),'') ~ '(virtual|docker|veth|vmware|hyper-v|loopback|kernel debug|wi-fi direct)'
 )
$$;

CREATE OR REPLACE FUNCTION mirv_agent.observation_component_class(p_facts jsonb) RETURNS text
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT CASE
  WHEN lower(btrim(coalesce(p_facts->>'component','')))='nic'
   AND mirv_agent.observation_is_virtual_nic(p_facts) THEN 'virtual'
  WHEN lower(btrim(coalesce(p_facts->>'component',''))) IN ('monitor','peripheral','printer','keyboard','mouse') THEN 'peripheral'
  ELSE 'internal' END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.peripheral_kind(p_facts jsonb) RETURNS text
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT CASE
  WHEN lower(btrim(coalesce(p_facts->>'component','')))='monitor' OR lower(btrim(coalesce(p_facts->>'kind','')))='monitor' THEN 'monitor'
  WHEN lower(btrim(coalesce(p_facts->>'component','')))='printer' OR lower(btrim(coalesce(p_facts->>'kind','')))='printer'
   OR lower(coalesce(p_facts->>'device_class','')) LIKE '%printer%'
   OR lower(coalesce(p_facts->>'name','')) ~ '(printer|laserjet|laser)'
   OR lower(coalesce(p_facts->>'model','')) ~ '(printer|laserjet|laser)' THEN 'printer'
  WHEN lower(coalesce(p_facts->>'device_class','')) LIKE '%keyboard%'
   OR lower(coalesce(p_facts->>'name','')) LIKE '%keyboard%'
   OR lower(coalesce(p_facts->>'model','')) LIKE '%keyboard%' THEN 'keyboard'
  WHEN lower(coalesce(p_facts->>'device_class','')) LIKE '%mouse%'
   OR lower(coalesce(p_facts->>'name','')) ~ '(mouse|mice)'
   OR lower(coalesce(p_facts->>'model','')) ~ '(mouse|mice)' THEN 'mouse'
  ELSE 'peripheral' END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.observation_is_internal_component(p_facts jsonb) RETURNS boolean
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT mirv_agent.observation_component_class(p_facts)='internal'
$$;

CREATE OR REPLACE FUNCTION mirv_agent.component_identity_label(p_facts jsonb) RETURNS text
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT btrim(concat_ws(' ',
  nullif(btrim(coalesce(p_facts->>'component','')),''),
  nullif(btrim(coalesce(p_facts->>'locator','')),''),
  nullif(btrim(coalesce(p_facts->>'socket','')),''),
  nullif(btrim(coalesce(p_facts->>'name','')),''),
  nullif(btrim(coalesce(p_facts->>'model','')),'')))
$$;

CREATE FUNCTION mirv_agent.observations_material_class_guard() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 IF NEW.entity_kind='component' THEN
  IF mirv_agent.observation_is_virtual_nic(NEW.facts) THEN
   NEW.manual_action:='ignored';
   NEW.match_state:='ignored';
  ELSIF mirv_agent.observation_component_class(NEW.facts)='peripheral' THEN
   IF TG_OP='INSERT' OR OLD.manual_action IS NULL OR OLD.manual_action NOT IN ('linked','created') THEN
    NEW.manual_action:='ignored';
    NEW.match_state:='ignored';
   END IF;
  END IF;
 END IF;
 RETURN NEW;
 END
$$;
CREATE TRIGGER agent_observations_material_class_guard
 BEFORE INSERT OR UPDATE OF facts,entity_kind ON mirv_agent.observations
 FOR EACH ROW EXECUTE FUNCTION mirv_agent.observations_material_class_guard();

-- Hide virtual NICs and unattached legacy peripherals from material proposals.
UPDATE mirv_agent.observations o
 SET manual_action='ignored',match_state='ignored'
 WHERE o.entity_kind='component'
  AND (mirv_agent.observation_is_virtual_nic(o.facts)
   OR (mirv_agent.observation_component_class(o.facts)='peripheral' AND o.manual_action NOT IN ('linked','created')));
UPDATE mirv_agent.observation_assets m SET removed_at=clock_timestamp()
 WHERE m.removed_at IS NULL AND EXISTS(
  SELECT 1 FROM mirv_agent.observations o WHERE o.id=m.observation_id AND o.org_id=m.org_id
   AND mirv_agent.observation_is_virtual_nic(o.facts));
UPDATE mirv_agent.stock_suggestions g SET status='stale',version=version+1,updated_at=clock_timestamp(),
 details=coalesce(g.details,'{}'::jsonb)||jsonb_build_object('stale_reason','virtual_or_peripheral_filtered')
 WHERE g.status='suggested' AND EXISTS(
  SELECT 1 FROM mirv_agent.observations o WHERE o.id=g.observation_id AND o.org_id=g.org_id
   AND (mirv_agent.observation_is_virtual_nic(o.facts)
    OR mirv_agent.observation_component_class(o.facts)='peripheral'));
UPDATE mirv_agent.inventory_suggestions g SET status='stale',version=version+1,updated_at=clock_timestamp(),
 details=coalesce(g.details,'{}'::jsonb)||jsonb_build_object('stale_reason','virtual_or_peripheral_filtered')
 WHERE g.status='suggested' AND g.component_observation_id IS NOT NULL AND EXISTS(
  SELECT 1 FROM mirv_agent.observations o WHERE o.id=g.component_observation_id AND o.org_id=g.org_id
   AND (mirv_agent.observation_is_virtual_nic(o.facts)
    OR mirv_agent.observation_component_class(o.facts)='peripheral'));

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
   AND mirv_agent.observation_is_internal_component(o.facts)
  WHERE s.id=p_system AND s.entity_kind='system'
  ORDER BY o.id LIMIT 512
 ) x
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
   AND (p_status='' OR d.status=p_status)
   AND NOT EXISTS(SELECT 1 FROM mirv_agent.observations vo WHERE vo.id=d.observation_id AND vo.org_id=d.org_id
     AND mirv_agent.observation_is_virtual_nic(vo.facts))
   ORDER BY d.created_at DESC,d.id LIMIT 100 OFFSET p_offset) d
 LEFT JOIN mirv_inv.assets a ON a.id=d.asset_id AND a.org_id=d.org_id
 LEFT JOIN mirv_agent.observations o ON o.id=d.observation_id AND o.org_id=d.org_id);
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
   AND (p_status='' OR g.status=p_status)
   AND NOT EXISTS(SELECT 1 FROM mirv_agent.observations vo WHERE vo.id=g.observation_id AND vo.org_id=g.org_id
     AND (mirv_agent.observation_is_virtual_nic(vo.facts)
      OR mirv_agent.observation_component_class(vo.facts)='peripheral'))
   ORDER BY g.created_at DESC,g.id LIMIT 100 OFFSET p_offset) g
 LEFT JOIN mirv_agent.observations o ON o.id=g.observation_id AND o.org_id=g.org_id
 LEFT JOIN mirv_inv.assets a ON a.id=g.candidate_asset_id AND a.org_id=g.org_id
 LEFT JOIN mirv_inv.stock_items si ON si.id=g.candidate_stock_item_id AND si.org_id=g.org_id);
 END
$$;

CREATE OR REPLACE FUNCTION mirv_inv.primary_inventory(p_actor_type text,p_actor uuid,p_org uuid,p_host_id uuid,p_host_fields jsonb,p_components jsonb)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE host mirv_inv.assets%ROWTYPE; existing_child mirv_inv.assets%ROWTYPE;
  host_created boolean:=false; nm text; kind_val text; ser text; inv text; acc text; mfr text; ctype text; mfr_key text;
  dept_id uuid; loc_id uuid; usr_id uuid; resp_id uuid; dir_book uuid; ref record;
  asset_id uuid; obs_id uuid; created boolean; result jsonb:='[]'::jsonb;
  assigned_ids uuid[]:='{}'; comp_count integer:=0; comp record;
  cand_ids uuid[]; reuse_ids uuid[]; conflict_ids uuid[]; no_reuse boolean;
  conflict_state text; conflict_reason text;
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
    WHERE e.key NOT IN ('name','kind','inventory_number','serial_number','manufacturer','accounting','notes',
     'department_id','location_id','user_id','responsible_id')
     OR jsonb_typeof(e.value) NOT IN ('string','null'))
  THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  nm:=btrim(coalesce(p_host_fields->>'name',''));
  kind_val:=coalesce(p_host_fields->>'kind','');
  IF length(nm) NOT BETWEEN 1 AND 255 OR kind_val NOT IN ('pc','server','network','peripheral') THEN
   RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  ser:=btrim(coalesce(p_host_fields->>'serial_number',''));
  inv:=btrim(coalesce(p_host_fields->>'inventory_number',''));
  mfr:=btrim(coalesce(p_host_fields->>'manufacturer',''));
  acc:=coalesce(p_host_fields->>'accounting','unrecorded');
  dept_id:=nullif(p_host_fields->>'department_id','')::uuid;
  loc_id:=nullif(p_host_fields->>'location_id','')::uuid;
  usr_id:=nullif(p_host_fields->>'user_id','')::uuid;
  resp_id:=nullif(p_host_fields->>'responsible_id','')::uuid;
  IF length(ser)>128 OR length(inv)>128 OR length(mfr)>255 OR acc NOT IN ('unrecorded','booked','written_off')
   OR length(coalesce(p_host_fields->>'notes',''))>4000
  THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  IF coalesce(dept_id,loc_id,usr_id,resp_id) IS NOT NULL THEN
   SELECT id INTO dir_book FROM mirv_dir.books WHERE org_id=p_org;
   FOR ref IN SELECT * FROM (VALUES (dept_id,'department'),(loc_id,'location'),(usr_id,'staff'),(resp_id,'staff')) v(id,kind) LOOP
    IF ref.id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM mirv_dir.records r WHERE r.id=ref.id AND r.book_id=dir_book AND r.kind=ref.kind AND r.archived_at IS NULL)
    THEN RAISE EXCEPTION 'invalid directory reference' USING ERRCODE='M0025'; END IF;
   END LOOP;
  END IF;
  INSERT INTO mirv_inv.assets(org_id,name,kind,inventory_number,serial_number,manufacturer,allocation,condition,
   accounting,obsolescence,disposition,supplier,notes,dir_book_id,department_id,location_id,user_id,responsible_id,origin,version,updated_at,created_at)
  VALUES(p_org,nm,kind_val,inv,ser,mfr,'service','unknown',acc,'unknown','retained','',
   coalesce(p_host_fields->>'notes',''),dir_book,dept_id,loc_id,usr_id,resp_id,'primary_inventory',1,clock_timestamp(),clock_timestamp())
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
    WHERE e.key NOT IN ('observation_id','name','serial_number','inventory_number','manufacturer','component_type','component','no_reuse')
     OR (e.key='no_reuse' AND jsonb_typeof(e.value)<>'boolean')
     OR (e.key<>'no_reuse' AND jsonb_typeof(e.value) NOT IN ('string','null')))
  THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  nm:=btrim(coalesce(comp.j->>'name',''));
  ser:=btrim(coalesce(comp.j->>'serial_number',''));
  inv:=btrim(coalesce(comp.j->>'inventory_number',''));
  mfr:=btrim(coalesce(comp.j->>'manufacturer',''));
  ctype:=lower(btrim(coalesce(comp.j->>'component_type','')));
  no_reuse:=coalesce((comp.j->>'no_reuse')::boolean,false);
  IF length(nm) NOT BETWEEN 1 AND 255 OR length(ser)>128 OR length(inv)>128 OR length(mfr)>255
   OR ctype NOT IN ('','disk','cpu','memory_module','nic','gpu','monitor','peripheral','baseboard','chassis')
  THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  obs_id:=nullif(comp.j->>'observation_id','')::uuid;
  asset_id:=NULL; created:=false; conflict_state:=NULL; conflict_reason:=NULL;
  cand_ids:='{}'::uuid[]; reuse_ids:='{}'::uuid[]; conflict_ids:='{}'::uuid[];
  mfr_key:=mirv_agent.normalize_manufacturer(mfr);
  WITH cand AS (
   SELECT a.id,a.parent_id,a.serial_conflict,a.inventory_conflict,
    (ctype<>'' AND a.component_type=ctype) AS type_strong,
    (ctype<>'' AND a.component_type<>'' AND a.component_type<>ctype) AS type_foreign,
    ((mfr_key='' AND mirv_agent.normalize_manufacturer(a.manufacturer)='')
     OR (mfr_key<>'' AND mirv_agent.normalize_manufacturer(a.manufacturer)=mfr_key)) AS mfr_strong,
    (mfr_key<>'' AND mirv_agent.normalize_manufacturer(a.manufacturer)<>''
     AND mirv_agent.normalize_manufacturer(a.manufacturer)<>mfr_key) AS mfr_foreign,
    (mirv_agent.normalize_identifier('serial',ser)<>''
     AND mirv_agent.normalize_identifier('serial',a.serial_number)=mirv_agent.normalize_identifier('serial',ser)) AS serial_match,
    (mirv_agent.normalize_identifier('inventory_number',inv)<>''
     AND mirv_agent.normalize_identifier('inventory_number',a.inventory_number)=mirv_agent.normalize_identifier('inventory_number',inv)) AS inv_match,
    (NOT no_reuse AND ser='' AND inv='' AND a.parent_id=host.id
     AND mirv_agent.normalize_text_key(a.name)=mirv_agent.normalize_text_key(nm)
     AND NOT (a.id=ANY(assigned_ids))) AS name_match,
    (NOT no_reuse AND obs_id IS NOT NULL AND EXISTS(SELECT 1 FROM mirv_agent.observation_assets m
     WHERE m.observation_id=obs_id AND m.org_id=p_org AND m.removed_at IS NULL AND m.asset_id=a.id)) AS linked
   FROM mirv_inv.assets a
   WHERE a.org_id=p_org AND a.archived_at IS NULL AND a.disposition='retained' AND a.kind='component'
    AND (
     (mirv_agent.normalize_identifier('serial',ser)<>''
      AND mirv_agent.normalize_identifier('serial',a.serial_number)=mirv_agent.normalize_identifier('serial',ser))
     OR (mirv_agent.normalize_identifier('inventory_number',inv)<>''
      AND mirv_agent.normalize_identifier('inventory_number',a.inventory_number)=mirv_agent.normalize_identifier('inventory_number',inv))
     OR (NOT no_reuse AND ser='' AND inv='' AND a.parent_id=host.id
      AND mirv_agent.normalize_text_key(a.name)=mirv_agent.normalize_text_key(nm)
      AND NOT (a.id=ANY(assigned_ids)))
     OR (NOT no_reuse AND obs_id IS NOT NULL AND EXISTS(SELECT 1 FROM mirv_agent.observation_assets m
      WHERE m.observation_id=obs_id AND m.org_id=p_org AND m.removed_at IS NULL AND m.asset_id=a.id))
    )
  ), classified AS (
   SELECT id,CASE
    WHEN serial_conflict OR inventory_conflict THEN 'conflict'
    WHEN linked AND NOT type_foreign AND NOT mfr_foreign THEN 'reuse'
    WHEN inv_match THEN CASE WHEN type_strong AND mfr_strong THEN 'reuse' ELSE 'conflict' END
    WHEN serial_match THEN
     CASE WHEN type_strong AND mfr_strong THEN CASE WHEN no_reuse THEN 'conflict' ELSE 'reuse' END
      WHEN type_foreign OR mfr_foreign THEN 'ignore' ELSE 'conflict' END
    WHEN name_match THEN CASE WHEN type_strong AND mfr_strong THEN 'reuse' ELSE 'conflict' END
    ELSE 'ignore' END AS kind
   FROM cand
  )
  SELECT coalesce(array_agg(DISTINCT id ORDER BY id) FILTER(WHERE kind='reuse'),'{}'::uuid[]),
   coalesce(array_agg(DISTINCT id ORDER BY id) FILTER(WHERE kind='conflict'),'{}'::uuid[]),
   coalesce(array_agg(DISTINCT id ORDER BY id) FILTER(WHERE kind<>'ignore'),'{}'::uuid[])
   INTO reuse_ids,conflict_ids,cand_ids FROM classified;
  IF cardinality(reuse_ids)=1 AND cardinality(conflict_ids)=0 THEN
   SELECT * INTO existing_child FROM mirv_inv.assets WHERE id=reuse_ids[1];
   IF existing_child.id=ANY(assigned_ids) THEN
    conflict_state:='ambiguous'; conflict_reason:='asset_already_matched_in_snapshot';
   ELSIF existing_child.parent_id IS NOT DISTINCT FROM host.id THEN
    asset_id:=existing_child.id; created:=false;
   ELSE
    conflict_state:='conflict';
    conflict_reason:=CASE WHEN existing_child.parent_id IS NULL
     THEN 'existing_standalone_component' ELSE 'existing_other_host_component' END;
   END IF;
  ELSIF cardinality(reuse_ids)+cardinality(conflict_ids)>1 THEN
   conflict_state:='ambiguous'; conflict_reason:='multiple_component_candidates';
  ELSIF cardinality(conflict_ids)=1 THEN
   conflict_state:='conflict'; conflict_reason:='existing_identifier_conflict';
   cand_ids:=conflict_ids;
  END IF;
  IF asset_id IS NOT NULL THEN
   assigned_ids:=array_append(assigned_ids,asset_id);
  ELSIF conflict_state IS NOT NULL THEN
   result:=result||jsonb_build_array(jsonb_build_object('observation_id',obs_id,'asset_id',NULL,
    'created',false,'state',conflict_state,'reason',conflict_reason,
    'candidate_asset_ids',to_jsonb(cand_ids),'component',coalesce(comp.j->>'component','')));
   CONTINUE;
  ELSE
   INSERT INTO mirv_inv.assets(org_id,name,kind,parent_id,inventory_number,serial_number,manufacturer,component_type,allocation,
    condition,accounting,obsolescence,disposition,supplier,notes,origin,version,updated_at,created_at)
   VALUES(p_org,nm,'component',host.id,inv,ser,mfr,ctype,'service','unknown',host.accounting,'unknown',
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



CREATE OR REPLACE FUNCTION mirv_inv.link_catalog(p_actor uuid,p_asset uuid)
 RETURNS TABLE(target_id uuid,kind text,name text,org_id uuid,collection_id uuid,version bigint,acl_version bigint,permissions integer,updated_at timestamptz)
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT t.id,'asset',t.name,t.org_id,NULL::uuid,t.version::bigint,NULL::bigint,NULL::integer,t.updated_at
 FROM mirv_inv.assets a JOIN mirv_inv.assets t ON t.org_id=a.org_id AND t.id<>a.id
 WHERE a.id=p_asset AND t.archived_at IS NULL AND t.disposition='retained'
 AND (
  (a.kind='software' AND t.kind IN ('server','pc','network','peripheral','vm'))
  OR (t.kind='software' AND a.kind IN ('server','pc','network','peripheral','vm'))
  OR (a.kind IN ('server','pc','network') AND t.kind='peripheral')
  OR (a.kind='peripheral' AND t.kind IN ('server','pc','network'))
  OR (a.kind IN ('server','pc','network') AND t.kind='component' AND t.component_type IN ('monitor','peripheral'))
  OR (a.kind='component' AND a.component_type IN ('monitor','peripheral') AND t.kind IN ('server','pc','network'))
 )
 AND mirv_dir.org_role(p_actor,t.org_id) IS NOT NULL
 UNION ALL
 SELECT d.id,'runbook',d.title,c.org_id,c.id,d.revision::bigint,NULL::bigint,NULL::integer,d.updated_at
 FROM mirv_inv.assets a JOIN mirv_kb.collections c ON (c.org_id=a.org_id OR c.org_id IS NULL) JOIN mirv_kb.documents d ON d.collection_id=c.id
 WHERE a.id=p_asset AND a.org_id IS NOT NULL AND c.scope_type<>'detached' AND c.archived_at IS NULL AND d.archived_at IS NULL AND mirv_kb.document_role(p_actor,d.id) IS NOT NULL
 UNION ALL
 SELECT v.id,'vault',v.label,v.org_id,NULL::uuid,v.revision,v.acl_version,g.permissions,v.updated_at
 FROM mirv_inv.assets a JOIN mirv_vault.records v ON v.org_id=a.org_id
 JOIN mirv_vault.grants g ON g.org_id=v.org_id AND g.record_id=v.id AND g.user_id=p_actor
 WHERE a.id=p_asset AND v.archived_at IS NULL AND (g.permissions&1)=1 AND mirv_dir.org_role(p_actor,v.org_id) IS NOT NULL
$$;

CREATE OR REPLACE FUNCTION mirv_agent.system_asset_candidates(p_org uuid,p_obs uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 WITH base AS (
  SELECT x->>'asset_id' AS asset_id FROM jsonb_array_elements(mirv_agent.asset_candidates(p_org,p_obs)) x
 ), component_match AS (
  SELECT a.id AS asset_id
  FROM mirv_agent.observations s
  JOIN mirv_agent.observations c ON c.org_id=s.org_id
   AND c.agent_id IS NOT DISTINCT FROM s.agent_id
   AND c.last_snapshot_id=s.last_snapshot_id
   AND c.entity_kind='component' AND mirv_agent.observation_is_internal_component(c.facts)
  JOIN mirv_agent.observation_identifiers i ON i.observation_id=c.id AND i.org_id=c.org_id AND i.strength='strong'
  JOIN mirv_inv.assets ca ON ca.org_id=p_org AND ca.kind='component'
   AND ca.archived_at IS NULL AND ca.disposition='retained'
   AND NOT ca.serial_conflict AND NOT ca.inventory_conflict
   AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,ca.serial_number,ca.inventory_number)
  JOIN mirv_inv.assets a ON a.id=ca.parent_id AND a.org_id=p_org
   AND a.archived_at IS NULL AND a.disposition='retained'
   AND a.kind IN ('server','pc','network')
  WHERE s.id=p_obs AND s.org_id=p_org AND s.entity_kind='system'
 ), ids AS (
  SELECT DISTINCT id FROM (
   SELECT asset_id::uuid AS id FROM base WHERE asset_id IS NOT NULL
   UNION SELECT asset_id AS id FROM component_match
  ) u
 )
 SELECT coalesce(jsonb_agg(jsonb_build_object(
  'asset_id',a.id,'name',a.name,'inventory_number',a.inventory_number,
  'serial_number',a.serial_number,'manufacturer',a.manufacturer,'accounting',a.accounting,
  'kind',a.kind,'archived_at',a.archived_at,'version',a.version,
  'reason',CASE WHEN EXISTS(SELECT 1 FROM base b WHERE b.asset_id=a.id::text) THEN 'identifier_or_name' ELSE 'component_match' END)
  ORDER BY a.name,a.id),'[]'::jsonb)
 FROM ids JOIN mirv_inv.assets a ON a.id=ids.id AND a.org_id=p_org
 WHERE a.archived_at IS NULL AND a.disposition='retained'
$$;

CREATE OR REPLACE FUNCTION mirv_agent.peripheral_candidates(p_org uuid,p_obs uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 WITH obs AS (
  SELECT o.id,o.facts
  FROM mirv_agent.observations o
  WHERE o.id=p_obs AND o.org_id=p_org AND o.entity_kind='component'
 ), identifiers AS (
  SELECT i.kind,i.value_normalized
  FROM mirv_agent.observation_identifiers i JOIN obs ON obs.id=i.observation_id
  WHERE i.org_id=p_org AND i.strength='strong' AND i.value_normalized<>''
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
  'reason',CASE WHEN EXISTS(
    SELECT 1 FROM identifiers i WHERE mirv_agent.asset_identifier_match(i.kind,i.value_normalized,a.serial_number,a.inventory_number)
   ) THEN 'strong' ELSE 'name' END)
  ORDER BY a.name,a.id),'[]'::jsonb)
 FROM mirv_inv.assets a, obs
 WHERE a.org_id=p_org AND a.archived_at IS NULL AND a.disposition='retained'
  AND (a.kind='peripheral' OR (a.kind='component' AND a.component_type IN ('monitor','peripheral')))
  AND (
   EXISTS(SELECT 1 FROM identifiers i WHERE mirv_agent.asset_identifier_match(i.kind,i.value_normalized,a.serial_number,a.inventory_number))
   OR EXISTS(
    SELECT 1 FROM names n
    WHERE n.name_key<>'' AND n.name_key=mirv_agent.normalize_text_key(a.name)
     AND (n.mfr_key='' OR mirv_agent.normalize_manufacturer(a.manufacturer)=''
      OR n.mfr_key=mirv_agent.normalize_manufacturer(a.manufacturer))
   )
  )
$$;

CREATE OR REPLACE FUNCTION mirv_agent.peripheral_asset_fields(p_obs uuid) RETURNS jsonb
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE f jsonb; kind text; nm text; mfr text; serial text;
 BEGIN
 SELECT facts INTO f FROM mirv_agent.observations WHERE id=p_obs AND entity_kind='component';
 IF NOT FOUND OR f IS NULL THEN RETURN NULL; END IF;
 kind:=mirv_agent.peripheral_kind(f);
 nm:=coalesce(nullif(btrim(coalesce(f->>'model','')),''),nullif(btrim(coalesce(f->>'name','')),''),
  nullif(btrim(coalesce(f->>'product','')),''),initcap(kind));
 mfr:=mirv_agent.observation_manufacturer_value(f);
 serial:=btrim(coalesce(f->>'serial_number',''));
 IF mirv_agent.placeholder_identifier(serial) THEN serial:=''; END IF;
 IF mirv_agent.placeholder_identifier(nm) THEN nm:=initcap(kind); END IF;
 RETURN jsonb_build_object('name',left(nm,255),'kind','peripheral',
  'manufacturer',left(coalesce(mfr,''),255),'serial_number',left(serial,128),
  'peripheral_kind',kind,'component_type','');
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.component_adopt_preview(p_org uuid,p_host uuid,p_obs uuid) RETURNS jsonb
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE payload jsonb; base_name text; ser text; inv text; mfr text; linked uuid; cand_ids uuid[]:='{}';
  cand_count integer; child record; state text; reason text;
 BEGIN
 SELECT mirv_agent.primary_component_payload(p_obs) INTO payload;
 IF payload IS NULL THEN RETURN jsonb_build_object('state','skipped'); END IF;
 base_name:=btrim(coalesce(payload->>'name',''));
 ser:=btrim(coalesce(payload->>'serial_number',''));
 inv:=btrim(coalesce(payload->>'inventory_number',''));
 mfr:=btrim(coalesce(payload->>'manufacturer',''));
 SELECT m.asset_id INTO linked FROM mirv_agent.observation_assets m
  WHERE m.observation_id=p_obs AND m.org_id=p_org AND m.removed_at IS NULL
  ORDER BY m.created_at DESC,m.id DESC LIMIT 1;
 IF linked IS NOT NULL THEN
  RETURN jsonb_build_object('state','reuse','reason','linked','asset_id',linked);
 END IF;
 SELECT coalesce(array_agg(DISTINCT a.id ORDER BY a.id),'{}'::uuid[]) INTO cand_ids
 FROM mirv_inv.assets a
 WHERE a.org_id=p_org AND a.archived_at IS NULL AND a.disposition='retained' AND a.kind='component'
  AND (
   EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
    WHERE i.observation_id=p_obs AND i.org_id=p_org AND i.strength='strong'
     AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,a.serial_number,a.inventory_number))
   OR (p_host IS NOT NULL AND ser='' AND inv='' AND a.parent_id=p_host
    AND mirv_agent.normalize_text_key(a.name)=mirv_agent.normalize_text_key(base_name))
  );
 cand_count:=coalesce(cardinality(cand_ids),0);
 IF cand_count=1 THEN
  SELECT * INTO child FROM mirv_inv.assets WHERE id=cand_ids[1];
  IF p_host IS NOT NULL AND child.parent_id IS NOT DISTINCT FROM p_host
   AND mirv_agent.observation_asset_compatible(p_obs,child.id) THEN
   state:='reuse'; reason:='existing_component';
  ELSE
   state:='conflict';
   reason:=CASE WHEN child.parent_id IS NULL THEN 'existing_standalone_component'
    ELSE 'existing_other_host_component' END;
  END IF;
 ELSIF cand_count>1 THEN
  state:='ambiguous'; reason:='multiple_component_candidates';
 ELSE
  state:='create'; reason:='';
 END IF;
 RETURN jsonb_build_object('state',state,'reason',reason,
  'candidate_asset_ids',to_jsonb(cand_ids),
  'candidates',(SELECT coalesce(jsonb_agg(jsonb_build_object(
    'asset_id',a.id,'name',a.name,'serial_number',a.serial_number,'inventory_number',a.inventory_number,
    'parent_id',a.parent_id,'parent_name',p.name,'accounting',a.accounting)
    ORDER BY a.name,a.id),'[]'::jsonb)
   FROM mirv_inv.assets a LEFT JOIN mirv_inv.assets p ON p.id=a.parent_id
   WHERE a.id=ANY(cand_ids)));
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.discovered_systems(p_token bytea,p_org uuid,p_match text,p_query text,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_match IS NULL OR p_match NOT IN ('','unmatched','matched','ambiguous','conflict','ignored')
 OR p_query IS NULL OR length(p_query)>255 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN (
  SELECT coalesce(jsonb_agg(jsonb_build_object(
   'id',x.id,'org_id',x.org_id,'agent_id',x.agent_id,'agent_hostname',x.agent_hostname,
   'snapshot_id',x.last_snapshot_id,'snapshot_sample_id',x.snapshot_sample_id,'source',x.source,
   'hostname',x.hostname,'display_name',x.hostname,'os',x.facts->>'os','os_version',x.facts->>'version',
   'arch',x.facts->>'arch','manufacturer',coalesce(x.facts->>'manufacturer',x.facts->>'vendor'),
   'model',coalesce(x.facts->>'model',x.facts->>'product_name'),
   'facts',x.facts,'match_state',x.match_state,'manual_action',x.manual_action,
   'primary_adopted_at',x.primary_adopted_at,'primary_adopted',x.primary_adopted_at IS NOT NULL,
   'version',x.version,'first_seen_at',x.first_seen_at,'last_seen_at',x.last_seen_at,'collected_at',x.collected_at,
   'linked_asset',CASE WHEN x.linked_asset_id IS NULL THEN NULL ELSE jsonb_build_object(
     'id',x.linked_asset_id,'name',x.linked_asset_name,'inventory_number',x.linked_asset_inventory_number,
     'serial_number',x.linked_asset_serial_number,'accounting',x.linked_asset_accounting,
     'kind',x.linked_asset_kind,'archived_at',x.linked_asset_archived_at,
     'disposition',x.linked_asset_disposition,'version',x.linked_asset_version,
     'manufacturer',x.linked_asset_manufacturer) END,
   'strong_identifiers',(SELECT coalesce(jsonb_agg(jsonb_build_object('kind',i.kind,'value',i.value_normalized) ORDER BY i.kind,i.value_normalized),'[]'::jsonb)
     FROM mirv_agent.observation_identifiers i WHERE i.observation_id=x.id AND i.strength='strong'),
   'has_strong_id',EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
     WHERE i.observation_id=x.id AND i.strength='strong' AND i.kind IN ('serial','uuid') AND i.value_normalized<>''),
   'strong_state',x.strong_state,
   'component_count',(SELECT count(*) FROM mirv_agent.observations c
     WHERE c.org_id=x.org_id AND c.agent_id IS NOT DISTINCT FROM x.agent_id AND c.last_snapshot_id=x.last_snapshot_id
      AND c.entity_kind='component' AND mirv_agent.observation_component_class(c.facts)='internal'
      AND c.manual_action NOT IN ('ignored','unlinked')),
   'peripheral_count',(SELECT count(*) FROM mirv_agent.observations c
     WHERE c.org_id=x.org_id AND c.agent_id IS NOT DISTINCT FROM x.agent_id AND c.last_snapshot_id=x.last_snapshot_id
      AND c.entity_kind='component' AND mirv_agent.observation_component_class(c.facts)='peripheral'),
   'discrepancy_count',(SELECT count(*) FROM mirv_agent.discrepancies d
     WHERE d.org_id=x.org_id
      AND (d.observation_id=x.id OR d.asset_id=x.linked_asset_id OR d.observation_id IN (
        SELECT c.id FROM mirv_agent.observations c WHERE c.org_id=x.org_id AND c.agent_id IS NOT DISTINCT FROM x.agent_id
         AND c.last_snapshot_id=x.last_snapshot_id AND c.entity_kind='component'
         AND NOT mirv_agent.observation_is_virtual_nic(c.facts)))
      AND NOT EXISTS(SELECT 1 FROM mirv_agent.observations vo WHERE vo.id=d.observation_id AND vo.org_id=d.org_id
        AND mirv_agent.observation_is_virtual_nic(vo.facts))),
   'open_discrepancy_count',(SELECT count(*) FROM mirv_agent.discrepancies d
     WHERE d.org_id=x.org_id AND d.status='open'
      AND (d.observation_id=x.id OR d.asset_id=x.linked_asset_id OR d.observation_id IN (
        SELECT c.id FROM mirv_agent.observations c WHERE c.org_id=x.org_id AND c.agent_id IS NOT DISTINCT FROM x.agent_id
         AND c.last_snapshot_id=x.last_snapshot_id AND c.entity_kind='component'
         AND NOT mirv_agent.observation_is_virtual_nic(c.facts)))
      AND NOT EXISTS(SELECT 1 FROM mirv_agent.observations vo WHERE vo.id=d.observation_id AND vo.org_id=d.org_id
        AND mirv_agent.observation_is_virtual_nic(vo.facts)))
   ) ORDER BY x.last_seen_at DESC,x.id),'[]'::jsonb)
  FROM (
   SELECT o.*,s.source,s.sample_id AS snapshot_sample_id,s.collected_at,ag.hostname AS agent_hostname,
    la.id AS linked_asset_id,la.name AS linked_asset_name,la.inventory_number AS linked_asset_inventory_number,
    la.serial_number AS linked_asset_serial_number,la.accounting AS linked_asset_accounting,
    la.kind AS linked_asset_kind,la.archived_at AS linked_asset_archived_at,
    la.disposition AS linked_asset_disposition,la.version AS linked_asset_version,la.manufacturer AS linked_asset_manufacturer,
    coalesce(o.facts->>'hostname',o.facts->>'name',o.facts->>'model','') AS hostname,
    mirv_agent.strong_match_summary(o.org_id,o.id)->>'state' AS strong_state
   FROM mirv_agent.observations o
   JOIN mirv_agent.snapshots s ON s.id=o.last_snapshot_id AND s.org_id=o.org_id
   LEFT JOIN mirv_agent.agents ag ON ag.id=o.agent_id AND ag.org_id=o.org_id
   LEFT JOIN LATERAL (
    SELECT a.id,a.name,a.inventory_number,a.serial_number,a.accounting,a.kind,a.archived_at,a.disposition,a.version,a.manufacturer
    FROM mirv_agent.observation_assets m
    JOIN mirv_inv.assets a ON a.id=m.asset_id AND a.org_id=o.org_id
    WHERE m.observation_id=o.id AND m.org_id=o.org_id AND m.removed_at IS NULL
    ORDER BY m.created_at DESC,m.id DESC LIMIT 1
   ) la ON true
   WHERE o.entity_kind='system'
    AND (p_org IS NULL OR o.org_id=p_org)
    AND mirv_dir.org_role(actor,o.org_id) IS NOT NULL
    AND (p_match='' OR o.match_state=p_match)
    AND (p_query='' OR strpos(lower(coalesce(o.facts::text,'')),lower(btrim(p_query)))>0
     OR EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
       WHERE i.observation_id=o.id AND strpos(lower(i.value_normalized),lower(btrim(p_query)))>0)
     OR EXISTS(SELECT 1 FROM mirv_agent.observation_assets m JOIN mirv_inv.assets a ON a.id=m.asset_id AND a.org_id=o.org_id
       WHERE m.observation_id=o.id AND m.removed_at IS NULL
        AND strpos(lower(a.name||' '||a.inventory_number||' '||a.serial_number),lower(btrim(p_query)))>0)
     OR EXISTS(SELECT 1 FROM mirv_agent.observations c
       WHERE c.org_id=o.org_id AND c.agent_id IS NOT DISTINCT FROM o.agent_id
        AND c.last_snapshot_id=o.last_snapshot_id AND c.entity_kind='component'
        AND mirv_agent.observation_component_class(c.facts) IN ('internal','peripheral')
        AND (strpos(lower(coalesce(c.facts::text,'')),lower(btrim(p_query)))>0
         OR EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers ci
           WHERE ci.observation_id=c.id AND strpos(lower(ci.value_normalized),lower(btrim(p_query)))>0))))
   ORDER BY o.last_seen_at DESC,o.id LIMIT 100 OFFSET p_offset
  ) x
 );
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.discovered_components(p_token bytea,p_org uuid,p_class text,p_query text,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_class IS NULL OR p_class NOT IN ('','internal','peripheral')
 OR p_query IS NULL OR length(p_query)>255 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN (
  SELECT coalesce(jsonb_agg(jsonb_build_object(
   'id',x.id,'org_id',x.org_id,'agent_id',x.agent_id,'snapshot_id',x.last_snapshot_id,
   'entity_kind','component','facts',x.facts,'match_state',x.match_state,'manual_action',x.manual_action,
   'version',x.version,'first_seen_at',x.first_seen_at,'last_seen_at',x.last_seen_at,
   'source',x.source,'collected_at',x.collected_at,
   'class',mirv_agent.observation_component_class(x.facts),
   'peripheral_kind',mirv_agent.peripheral_kind(x.facts),
   'hostname',coalesce(x.facts->>'hostname',x.facts->>'name',x.facts->>'model',x.facts->>'component',''),
   'identifiers',(SELECT coalesce(jsonb_agg(jsonb_build_object('kind',i.kind,'value',i.value_normalized,'strength',i.strength,'source_key',i.source_key) ORDER BY i.strength DESC,i.kind,i.value_normalized),'[]'::jsonb)
     FROM mirv_agent.observation_identifiers i WHERE i.observation_id=x.id),
   'matches',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',m.id,'asset_id',m.asset_id,'asset_name',a.name,'match_type',m.match_type,'created_at',m.created_at) ORDER BY m.created_at DESC),'[]'::jsonb)
     FROM mirv_agent.observation_assets m JOIN mirv_inv.assets a ON a.id=m.asset_id AND a.org_id=x.org_id
     WHERE m.observation_id=x.id AND m.org_id=x.org_id AND m.removed_at IS NULL),
   'linked_asset',(SELECT jsonb_build_object('id',a.id,'name',a.name,'inventory_number',a.inventory_number,'accounting',a.accounting)
     FROM mirv_agent.observation_assets m JOIN mirv_inv.assets a ON a.id=m.asset_id AND a.org_id=x.org_id
     WHERE m.observation_id=x.id AND m.org_id=x.org_id AND m.removed_at IS NULL ORDER BY m.created_at DESC LIMIT 1),
   'candidates',(SELECT CASE WHEN mirv_agent.observation_component_class(x.facts)='peripheral'
     THEN mirv_agent.peripheral_candidates(x.org_id,x.id) ELSE mirv_agent.asset_candidates(x.org_id,x.id) END)
   ) ORDER BY x.last_seen_at DESC,x.id),'[]'::jsonb)
  FROM (
   SELECT o.*,s.source,s.collected_at
   FROM mirv_agent.observations o
   JOIN mirv_agent.snapshots s ON s.id=o.last_snapshot_id AND s.org_id=o.org_id
   WHERE o.entity_kind='component'
    AND (p_org IS NULL OR o.org_id=p_org)
    AND mirv_dir.org_role(actor,o.org_id) IS NOT NULL
    AND NOT mirv_agent.observation_is_virtual_nic(o.facts)
    AND (p_class='' OR mirv_agent.observation_component_class(o.facts)=p_class)
    AND (p_query='' OR strpos(lower(coalesce(o.facts::text,'')),lower(btrim(p_query)))>0
     OR EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
       WHERE i.observation_id=o.id AND strpos(lower(i.value_normalized),lower(btrim(p_query)))>0))
   ORDER BY o.last_seen_at DESC,o.id LIMIT 100 OFFSET p_offset
  ) x
 );
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.discovered_detail(p_token bytea,p_id uuid)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; o mirv_agent.observations%ROWTYPE; base jsonb; linked jsonb;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR p_id IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO o FROM mirv_agent.observations WHERE id=p_id;
 IF NOT FOUND OR mirv_dir.org_role(actor,o.org_id) IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 base:=mirv_agent.observation_json(o.id);
 linked:=(
  SELECT jsonb_build_object('id',a.id,'name',a.name,'inventory_number',a.inventory_number,
   'serial_number',a.serial_number,'accounting',a.accounting,'kind',a.kind,'archived_at',a.archived_at,
   'disposition',a.disposition,'version',a.version,'manufacturer',a.manufacturer,
   'department_name',d.name,'location_name',l.name,'user_name',u.name,'responsible_name',r.name)
  FROM mirv_agent.observation_assets m
  JOIN mirv_inv.assets a ON a.id=m.asset_id AND a.org_id=o.org_id
  LEFT JOIN mirv_dir.records d ON d.id=a.department_id
  LEFT JOIN mirv_dir.records l ON l.id=a.location_id
  LEFT JOIN mirv_dir.records u ON u.id=a.user_id
  LEFT JOIN mirv_dir.records r ON r.id=a.responsible_id
  WHERE m.observation_id=o.id AND m.org_id=o.org_id AND m.removed_at IS NULL
  ORDER BY m.created_at DESC,m.id DESC LIMIT 1);
 RETURN base || jsonb_build_object(
  'linked_asset',linked,
  'has_strong_id',EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
    WHERE i.observation_id=o.id AND i.org_id=o.org_id AND i.strength='strong'
     AND i.kind IN ('serial','uuid') AND i.value_normalized<>''),
  'strong_state',CASE WHEN o.entity_kind='system' THEN mirv_agent.strong_match_summary(o.org_id,o.id)->>'state'
    ELSE mirv_agent.strong_match_summary(o.org_id,o.id)->>'state' END,
  'agent',(SELECT jsonb_build_object('id',ag.id,'hostname',ag.hostname,'os',ag.os,'arch',ag.arch,
    'agent_version',ag.agent_version,'last_seen_at',ag.last_seen_at)
   FROM mirv_agent.agents ag WHERE ag.id=o.agent_id AND ag.org_id=o.org_id),
  'card_candidates',CASE WHEN o.entity_kind='system' THEN mirv_agent.system_asset_candidates(o.org_id,o.id)
   ELSE mirv_agent.asset_candidates(o.org_id,o.id) END,
  'components',CASE WHEN o.entity_kind='system' THEN (
   SELECT coalesce(jsonb_agg(jsonb_build_object(
    'id',c.id,'entity_kind',c.entity_kind,'facts',c.facts,'match_state',c.match_state,
    'manual_action',c.manual_action,'version',c.version,'first_seen_at',c.first_seen_at,'last_seen_at',c.last_seen_at,
    'class',mirv_agent.observation_component_class(c.facts),
    'peripheral_kind',mirv_agent.peripheral_kind(c.facts),
    'identifiers',(SELECT coalesce(jsonb_agg(jsonb_build_object('kind',i.kind,'value',i.value_normalized,'strength',i.strength,'source_key',i.source_key) ORDER BY i.strength DESC,i.kind,i.value_normalized),'[]'::jsonb)
      FROM mirv_agent.observation_identifiers i WHERE i.observation_id=c.id),
    'matches',(SELECT coalesce(jsonb_agg(jsonb_build_object('id',m.id,'asset_id',m.asset_id,'asset_name',a.name,'match_type',m.match_type,'created_at',m.created_at) ORDER BY m.created_at DESC),'[]'::jsonb)
      FROM mirv_agent.observation_assets m JOIN mirv_inv.assets a ON a.id=m.asset_id AND a.org_id=c.org_id
      WHERE m.observation_id=c.id AND m.org_id=c.org_id AND m.removed_at IS NULL),
    'candidates',CASE WHEN mirv_agent.observation_component_class(c.facts)='peripheral'
      THEN mirv_agent.peripheral_candidates(c.org_id,c.id) ELSE mirv_agent.asset_candidates(c.org_id,c.id) END
   ) ORDER BY mirv_agent.observation_component_class(c.facts),c.facts->>'component',c.id),'[]'::jsonb)
   FROM mirv_agent.observations c
   WHERE c.org_id=o.org_id AND c.agent_id IS NOT DISTINCT FROM o.agent_id
    AND c.last_snapshot_id=o.last_snapshot_id AND c.entity_kind='component'
    AND NOT mirv_agent.observation_is_virtual_nic(c.facts)
  ) ELSE '[]'::jsonb END,
  'inventory_suggestions',CASE WHEN o.entity_kind='system' THEN coalesce((
   SELECT jsonb_agg(j.x ORDER BY j.ord)
   FROM jsonb_array_elements(coalesce(base->'inventory_suggestions','[]'::jsonb)) WITH ORDINALITY j(x,ord)
   WHERE NOT EXISTS(
    SELECT 1 FROM mirv_agent.observations vo
    WHERE vo.id=nullif(j.x->>'component_observation_id','')::uuid AND vo.org_id=o.org_id
     AND (mirv_agent.observation_is_virtual_nic(vo.facts)
      OR mirv_agent.observation_component_class(vo.facts)='peripheral'))) ,'[]'::jsonb)
   ELSE base->'inventory_suggestions' END,
  'context_stock_suggestions',CASE WHEN o.entity_kind='system' THEN (
   SELECT coalesce(jsonb_agg(jsonb_build_object(
    'id',g.id,'org_id',g.org_id,'observation_id',g.observation_id,'serial_normalized',g.serial_normalized,
    'candidate_asset_id',CASE WHEN a.id IS NOT NULL THEN g.candidate_asset_id END,'candidate_asset_name',a.name,
    'candidate_stock_item_id',CASE WHEN si.id IS NOT NULL THEN g.candidate_stock_item_id END,
    'candidate_stock_item_name',si.name,
    'candidate_quantity',CASE WHEN si.id IS NOT NULL THEN coalesce((SELECT sum(l.quantity) FROM mirv_inv.stock_lots l WHERE l.item_id=si.id),0)::text END,
    'status',g.status,'details',g.details,'version',g.version,'created_at',g.created_at,'updated_at',g.updated_at,
    'hostname',coalesce(co.facts->>'hostname',co.facts->>'name',co.facts->>'component',''),
    'component',co.facts->>'component') ORDER BY g.created_at DESC,g.id),'[]'::jsonb)
   FROM mirv_agent.stock_suggestions g
   LEFT JOIN mirv_inv.assets a ON a.id=g.candidate_asset_id AND a.org_id=o.org_id
   LEFT JOIN mirv_inv.stock_items si ON si.id=g.candidate_stock_item_id AND si.org_id=o.org_id
   LEFT JOIN mirv_agent.observations co ON co.id=g.observation_id AND co.org_id=o.org_id
   WHERE g.org_id=o.org_id AND (
    g.observation_id=o.id OR g.observation_id IN (
     SELECT c.id FROM mirv_agent.observations c
     WHERE c.org_id=o.org_id AND c.agent_id IS NOT DISTINCT FROM o.agent_id
      AND c.last_snapshot_id=o.last_snapshot_id AND c.entity_kind='component'
      AND NOT mirv_agent.observation_is_virtual_nic(c.facts)
      AND mirv_agent.observation_component_class(c.facts)='internal'))
     AND NOT EXISTS(SELECT 1 FROM mirv_agent.observations vo WHERE vo.id=g.observation_id AND vo.org_id=g.org_id
       AND mirv_agent.observation_is_virtual_nic(vo.facts))
  ) ELSE '[]'::jsonb END,
  'context_discrepancies',CASE WHEN o.entity_kind='system' THEN (
   SELECT coalesce(jsonb_agg(jsonb_build_object(
    'id',d.id,'observation_id',d.observation_id,
    'asset_id',CASE WHEN a.id IS NOT NULL THEN d.asset_id END,
    'kind',d.kind,'severity',d.severity,'status',d.status,'details',d.details,
    'version',d.version,'created_at',d.created_at,'component',co.facts->>'component',
    'hostname',coalesce(co.facts->>'hostname',co.facts->>'name','')) ORDER BY d.created_at DESC,d.id),'[]'::jsonb)
   FROM mirv_agent.discrepancies d
   LEFT JOIN mirv_inv.assets a ON a.id=d.asset_id AND a.org_id=o.org_id
   LEFT JOIN mirv_agent.observations co ON co.id=d.observation_id AND co.org_id=o.org_id
   WHERE d.org_id=o.org_id
    AND (d.observation_id=o.id
     OR d.observation_id IN (SELECT c.id FROM mirv_agent.observations c
       WHERE c.org_id=o.org_id AND c.agent_id IS NOT DISTINCT FROM o.agent_id
        AND c.last_snapshot_id=o.last_snapshot_id AND c.entity_kind='component'
        AND NOT mirv_agent.observation_is_virtual_nic(c.facts))
     OR d.asset_id=(SELECT m.asset_id FROM mirv_agent.observation_assets m
       WHERE m.observation_id=o.id AND m.org_id=o.org_id AND m.removed_at IS NULL ORDER BY m.created_at DESC LIMIT 1))
    AND NOT EXISTS(SELECT 1 FROM mirv_agent.observations vo WHERE vo.id=d.observation_id AND vo.org_id=d.org_id
      AND mirv_agent.observation_is_virtual_nic(vo.facts))
  ) ELSE base->'discrepancies' END
 );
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
   'action',CASE WHEN jsonb_array_length(pc.candidates)=1 THEN 'reuse'
     WHEN jsonb_array_length(pc.candidates)>1 THEN 'ambiguous' ELSE 'create' END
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
  result jsonb; key_piece text;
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
   OR EXISTS(SELECT 1 FROM jsonb_each(item) e WHERE e.key NOT IN ('observation_id','include','inventory_number','asset_id')
     OR jsonb_typeof(e.value) NOT IN ('string','boolean','null')) THEN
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
  status:='reused'; match_reason:='explicit';
  IF target_periph IS NOT NULL THEN
   SELECT * INTO periph_asset FROM mirv_inv.assets WHERE id=target_periph AND org_id=o.org_id FOR UPDATE;
   IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
   IF (periph_asset.kind<>'peripheral'
       AND NOT (periph_asset.kind='component' AND periph_asset.component_type IN ('monitor','peripheral')))
    OR periph_asset.archived_at IS NOT NULL OR periph_asset.disposition<>'retained' THEN
    RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
  ELSE
   cands:=mirv_agent.peripheral_candidates(o.org_id,obs_id);
   IF jsonb_array_length(cands)=1 THEN
    target_periph:=(cands->0->>'asset_id')::uuid; match_reason:=coalesce(cands->0->>'reason','candidate');
   ELSIF jsonb_array_length(cands)>1 THEN
    RAISE EXCEPTION 'ambiguous peripheral candidate' USING ERRCODE='M0014';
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

CREATE OR REPLACE FUNCTION mirv_inv.asset_agent_context(p_token bytea,p_asset uuid)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_inv.assets%ROWTYPE; role_name text; system_id uuid; v_agent_id uuid;
  v_snap_id uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR p_asset IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO a FROM mirv_inv.assets WHERE id=p_asset;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_inv.role_for(actor,a.org_id,a.custodian_id);
 IF role_name IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF a.org_id IS NOT NULL THEN
  SELECT o.id,o.agent_id,o.last_snapshot_id INTO system_id,v_agent_id,v_snap_id
   FROM mirv_agent.observations o
   JOIN mirv_agent.observation_assets m ON m.observation_id=o.id AND m.org_id=o.org_id AND m.removed_at IS NULL
   WHERE o.org_id=a.org_id AND o.entity_kind='system' AND m.asset_id=a.id
   ORDER BY o.last_seen_at DESC,o.id DESC LIMIT 1;
 END IF;
 RETURN jsonb_build_object(
  'linked',system_id IS NOT NULL,
  'observation',CASE WHEN system_id IS NULL THEN NULL ELSE (
   SELECT jsonb_build_object('id',o.id,'agent_id',o.agent_id,'match_state',o.match_state,
    'manual_action',o.manual_action,'primary_adopted_at',o.primary_adopted_at,
    'last_seen_at',o.last_seen_at,'hostname',coalesce(o.facts->>'hostname',o.facts->>'name',''),
    'snapshot_id',o.last_snapshot_id,'snapshot_sample_id',s.sample_id,
    'snapshot_collected_at',s.collected_at,'snapshot_received_at',s.received_at,'source',s.source)
   FROM mirv_agent.observations o JOIN mirv_agent.snapshots s ON s.id=o.last_snapshot_id AND s.org_id=o.org_id
   WHERE o.id=system_id) END,
  'agent',CASE WHEN v_agent_id IS NULL THEN NULL ELSE (
   SELECT jsonb_build_object('id',ag.id,'hostname',ag.hostname,'os',ag.os,'arch',ag.arch,
    'agent_version',ag.agent_version,'last_seen_at',ag.last_seen_at,
    'revoked_at',ag.revoked_at,'archived_at',ag.archived_at)
   FROM mirv_agent.agents ag WHERE ag.id=v_agent_id AND ag.org_id=a.org_id) END,
  'latest_snapshot',CASE WHEN v_agent_id IS NULL THEN NULL ELSE (
   SELECT jsonb_build_object('sample_id',s.sample_id,'snapshot_id',s.id,'source',s.source,
    'collected_at',s.collected_at,'received_at',s.received_at,'summary',s.summary)
   FROM mirv_agent.snapshots s WHERE s.org_id=a.org_id AND s.agent_id=v_agent_id
   ORDER BY s.received_at DESC,s.id DESC LIMIT 1) END,
  'snapshots',CASE WHEN v_agent_id IS NULL THEN '[]'::jsonb ELSE (
   SELECT coalesce(jsonb_agg(jsonb_build_object('sample_id',s.sample_id,'snapshot_id',s.id,
    'source',s.source,'collected_at',s.collected_at,'received_at',s.received_at,'summary',s.summary)
    ORDER BY s.received_at DESC,s.id DESC),'[]'::jsonb)
   FROM (SELECT * FROM mirv_agent.snapshots WHERE org_id=a.org_id AND agent_id=v_agent_id
    ORDER BY received_at DESC,id DESC LIMIT 30) s) END,
  'discrepancies',CASE WHEN a.org_id IS NULL THEN '[]'::jsonb ELSE (
   SELECT coalesce(jsonb_agg(jsonb_build_object('id',d.id,'observation_id',d.observation_id,
    'asset_id',d.asset_id,'kind',d.kind,'severity',d.severity,'status',d.status,
    'details',d.details,'version',d.version,'created_at',d.created_at,
    'component',o.facts->>'component') ORDER BY d.created_at DESC,d.id),'[]'::jsonb)
   FROM (SELECT * FROM mirv_agent.discrepancies d WHERE d.org_id=a.org_id
    AND (d.asset_id=a.id OR d.observation_id=system_id
     OR d.observation_id IN (SELECT c.id FROM mirv_agent.observations c
      WHERE c.org_id=a.org_id AND c.agent_id IS NOT DISTINCT FROM v_agent_id
       AND c.last_snapshot_id=v_snap_id AND c.entity_kind='component'
       AND NOT mirv_agent.observation_is_virtual_nic(c.facts)))
    AND NOT EXISTS(SELECT 1 FROM mirv_agent.observations vo
      WHERE vo.id=d.observation_id AND vo.org_id=d.org_id
       AND mirv_agent.observation_is_virtual_nic(vo.facts))
    ORDER BY d.created_at DESC,d.id LIMIT 50) d
   LEFT JOIN mirv_agent.observations o ON o.id=d.observation_id AND o.org_id=d.org_id) END,
  'inventory_suggestions',CASE WHEN system_id IS NULL THEN '[]'::jsonb ELSE (
   SELECT coalesce(jsonb_agg(jsonb_build_object('id',g.id,'operation',g.operation,
    'component_observation_id',g.component_observation_id,'asset_id',g.asset_id,'asset_name',al.name,
    'asset_serial_number',al.serial_number,'source_host_id',g.source_host_id,'source_host_name',sh.name,
    'target_host_id',g.target_host_id,'target_host_name',th.name,'status',g.status,
    'version',g.version,'details',g.details,'created_at',g.created_at)
    ORDER BY g.created_at DESC,g.id),'[]'::jsonb)
   FROM mirv_agent.inventory_suggestions g
   LEFT JOIN mirv_inv.assets al ON al.id=g.asset_id AND al.org_id=g.org_id
   LEFT JOIN mirv_inv.assets sh ON sh.id=g.source_host_id AND sh.org_id=g.org_id
   LEFT JOIN mirv_inv.assets th ON th.id=g.target_host_id AND th.org_id=g.org_id
   WHERE g.org_id=a.org_id AND g.system_observation_id=system_id) END,
  'connected_peripherals',CASE WHEN a.org_id IS NULL THEN '[]'::jsonb ELSE (
   SELECT coalesce(jsonb_agg(jsonb_build_object('id',p.id,'name',p.name,
    'inventory_number',p.inventory_number,'serial_number',p.serial_number,
    'manufacturer',p.manufacturer,'accounting',p.accounting,'version',p.version,
    'updated_at',p.updated_at,'link_id',l.id) ORDER BY p.name,p.id),'[]'::jsonb)
   FROM mirv_inv.links l
   JOIN mirv_inv.assets p ON ((l.asset_id=a.id AND p.id=l.target_asset_id)
     OR (l.target_asset_id=a.id AND p.id=l.asset_id))
    AND p.org_id=a.org_id
    AND (p.kind='peripheral' OR (p.kind='component' AND p.component_type IN ('monitor','peripheral')))
    AND p.archived_at IS NULL AND p.disposition='retained'
   WHERE l.asset_id=a.id OR l.target_asset_id=a.id) END);
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.primary_component_payload(p_obs uuid) RETURNS jsonb
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE f jsonb; base text; suffix text; serial text; tag text; comp text; ctype text; mfr text;
 BEGIN
 SELECT facts INTO f FROM mirv_agent.observations WHERE id=p_obs AND entity_kind='component';
 IF NOT FOUND OR f IS NULL THEN RETURN NULL; END IF;
 comp:=coalesce(f->>'component','');
 ctype:=mirv_agent.observation_component_type(f);
 mfr:=mirv_agent.observation_manufacturer_value(f);
 base:=coalesce(nullif(btrim(f->>'model'),''),nullif(btrim(f->>'name'),''),
  nullif(btrim(f->>'product'),''),nullif(btrim(f->>'part_number'),''));
 IF base IS NULL OR mirv_agent.placeholder_identifier(base) THEN
  base:=CASE comp
   WHEN 'baseboard' THEN nullif(btrim(concat_ws(' ',nullif(btrim(coalesce(f->>'manufacturer',f->>'vendor','')),''),
    nullif(btrim(coalesce(f->>'product','')),''))),'')
   WHEN 'chassis' THEN nullif(btrim(concat_ws(' ',nullif(btrim(coalesce(f->>'manufacturer',f->>'vendor','')),''),
    nullif(btrim(coalesce(f->>'type','')),''))),'')
   WHEN 'gpu' THEN nullif(btrim(concat_ws(' ',nullif(mfr,''),
    coalesce(nullif(btrim(coalesce(f->>'model','')),''),nullif(btrim(coalesce(f->>'pci_id','')),'')))),'')
   ELSE null END;
 END IF;
 IF base IS NULL OR base='' THEN base:=initcap(replace(comp,'_',' ')); END IF;
 IF base IS NULL OR base='' THEN base:='Component'; END IF;
 suffix:=coalesce(nullif(btrim(f->>'locator',''),''),nullif(btrim(f->>'socket',''),''),
  nullif(btrim(f->>'connector',''),''));
 IF suffix<>'' THEN base:=left(base,200)||' · '||left(suffix,50); END IF;
 SELECT min(i.value_normalized) INTO serial FROM mirv_agent.observation_identifiers i
  WHERE i.observation_id=p_obs AND i.kind='serial' AND i.strength='strong' AND i.value_normalized<>'';
 SELECT min(i.value_normalized) INTO tag FROM mirv_agent.observation_identifiers i
  WHERE i.observation_id=p_obs AND i.kind='asset_tag' AND i.value_normalized<>'';
 RETURN jsonb_build_object('observation_id',p_obs,'name',left(btrim(base),255),
  'component_type',ctype,'manufacturer',left(coalesce(mfr,''),255),
  'serial_number',left(coalesce(serial,''),128),'inventory_number',left(coalesce(tag,''),128),
  'component',comp);
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.inventory_suggestions_list(p_token bytea,p_org uuid,p_status text,p_offset integer)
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
   AND NOT EXISTS(SELECT 1 FROM mirv_agent.observations vo
    WHERE vo.id=g.component_observation_id AND vo.org_id=g.org_id
     AND (mirv_agent.observation_is_virtual_nic(vo.facts)
      OR mirv_agent.observation_component_class(vo.facts)='peripheral'))
  ORDER BY g.created_at DESC,g.id LIMIT 100 OFFSET p_offset) g
 LEFT JOIN mirv_inv.assets a ON a.id=g.asset_id AND a.org_id=g.org_id
 LEFT JOIN mirv_inv.assets sh ON sh.id=g.source_host_id AND sh.org_id=g.org_id
 LEFT JOIN mirv_inv.assets th ON th.id=g.target_host_id AND th.org_id=g.org_id
 LEFT JOIN mirv_agent.observations s ON s.id=g.system_observation_id AND s.org_id=g.org_id
 LEFT JOIN mirv_agent.observations c ON c.id=g.component_observation_id AND c.org_id=g.org_id);
 END
$$;

-- Keep peripheral observations outside internal composition reconciliation.
-- Peripherals are accounted as standalone assets with their own manual links.
CREATE OR REPLACE FUNCTION mirv_agent.reconcile_system(p_org uuid,p_system uuid) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE sys mirv_agent.observations%ROWTYPE; host mirv_inv.assets%ROWTYPE; comp record; child record; grp record;
  asset mirv_inv.assets%ROWTYPE; incomplete boolean:=false; current_obs_ids uuid[]:='{}';
  used_assets uuid[]:='{}'; handled_obs uuid[]:='{}'; kept uuid[]:='{}';
  link_asset uuid; manual_choice boolean; valid_link boolean; obs_has_strong boolean;
  cand_ids uuid[]; cand_count integer; asset_ids uuid[]; obs_ids uuid[]; obs_count integer; asset_count integer; idx integer;
  key text; group_key text; sug_details jsonb; sug_id uuid; linked_obs uuid; summary jsonb;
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
   AND o.last_snapshot_id=sys.last_snapshot_id AND o.entity_kind='component' AND mirv_agent.observation_component_class(o.facts)='internal';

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
   AND mirv_agent.observation_component_class(o.facts)='internal'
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
    IF link_asset IS NOT NULL THEN used_assets:=array_append(used_assets,link_asset); END IF;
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
   AND mirv_agent.observation_component_class(o.facts)='internal'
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
    IF link_asset IS NOT NULL THEN used_assets:=array_append(used_assets,link_asset); END IF;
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
   AND mirv_agent.observation_component_class(o.facts)='internal'
   AND NOT o.id=ANY(handled_obs)
  ORDER BY o.identity_key,o.id LOOP
  obs_has_strong:=EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
   WHERE i.observation_id=comp.id AND i.org_id=p_org AND i.strength='strong' AND i.value_normalized<>'');
  IF NOT obs_has_strong THEN CONTINUE; END IF;
  summary:=mirv_agent.strong_match_summary_ext(p_org,comp.id,false);
  SELECT coalesce(array_agg((x)::uuid ORDER BY (x)::uuid),'{}'::uuid[])
   INTO cand_ids FROM jsonb_array_elements_text(coalesce(summary->'asset_ids','[]'::jsonb)) x;
  cand_count:=cardinality(cand_ids);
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
  IF summary->>'state'='matched' THEN
   SELECT * INTO asset FROM mirv_inv.assets WHERE id=cand_ids[1] FOR UPDATE;
   IF asset.id=ANY(used_assets) OR NOT mirv_agent.observation_asset_compatible(comp.id,asset.id) THEN
    used_assets:=used_assets||cand_ids;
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
  ELSIF summary->>'state' IN ('ambiguous','conflict') THEN
   used_assets:=used_assets||cand_ids;
   UPDATE mirv_agent.observation_assets SET removed_at=clock_timestamp()
    WHERE observation_id=comp.id AND removed_at IS NULL;
   UPDATE mirv_agent.observations SET match_state=summary->>'state',manual_action='',
    version=CASE WHEN match_state=summary->>'state' AND manual_action='' THEN version ELSE version+1 END WHERE id=comp.id;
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
    AND mirv_agent.observation_component_class(o.facts)='internal'
    AND NOT o.id=ANY(handled_obs)
    AND NOT EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
     WHERE i.observation_id=o.id AND i.org_id=p_org AND i.strength='strong' AND i.value_normalized<>'')
   UNION
   SELECT mirv_agent.component_asset_key(a.id) AS key
   FROM mirv_inv.assets a
   WHERE a.org_id=p_org AND a.parent_id=host.id AND a.archived_at IS NULL
    AND a.disposition='retained' AND a.kind='component' AND NOT a.id=ANY(used_assets)
    AND NOT a.serial_conflict AND NOT a.inventory_conflict
  ) u WHERE u.key IS NOT NULL AND u.key<>'' ORDER BY u.key LOOP
  group_key:=grp.key;
  SELECT coalesce(array_agg(o.id ORDER BY o.identity_key,o.id),'{}'::uuid[]) INTO obs_ids
   FROM mirv_agent.observations o
   WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM sys.agent_id
    AND o.last_snapshot_id=sys.last_snapshot_id AND o.entity_kind='component'
    AND mirv_agent.observation_component_class(o.facts)='internal'
    AND NOT o.id=ANY(handled_obs)
    AND NOT EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
     WHERE i.observation_id=o.id AND i.org_id=p_org AND i.strength='strong' AND i.value_normalized<>'')
    AND mirv_agent.component_payload_key(o.id)=group_key;
  SELECT coalesce(array_agg(a.id ORDER BY a.id),'{}'::uuid[]) INTO asset_ids
   FROM mirv_inv.assets a
   WHERE a.org_id=p_org AND a.parent_id=host.id AND a.archived_at IS NULL
    AND a.disposition='retained' AND a.kind='component' AND NOT a.id=ANY(used_assets)
    AND NOT a.serial_conflict AND NOT a.inventory_conflict
    AND mirv_agent.component_asset_key(a.id)=group_key;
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
      UPDATE mirv_agent.observations SET match_state='matched',manual_action='',
       version=CASE WHEN match_state='matched' AND manual_action='' THEN version ELSE version+1 END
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
     UPDATE mirv_agent.observations SET match_state='matched',manual_action='',
      version=CASE WHEN match_state='matched' AND manual_action='' THEN version ELSE version+1 END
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
     UPDATE mirv_agent.observations SET match_state='matched',manual_action='',
      version=CASE WHEN match_state='matched' AND manual_action='' THEN version ELSE version+1 END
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
   AND mirv_agent.observation_component_class(o.facts)='internal'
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
   IF child.id=ANY(used_assets) OR child.serial_conflict OR child.inventory_conflict THEN CONTINUE; END IF;
   IF EXISTS(SELECT 1 FROM mirv_agent.observations o
    WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM sys.agent_id
     AND o.last_snapshot_id=sys.last_snapshot_id AND o.entity_kind='component'
     AND mirv_agent.observation_component_class(o.facts)='internal'
     AND o.match_state IN ('conflict','ambiguous')
     AND (EXISTS(SELECT 1 FROM mirv_agent.observation_assets m WHERE m.observation_id=o.id
          AND m.org_id=p_org AND m.removed_at IS NULL AND m.asset_id=child.id)
      OR mirv_agent.observation_asset_has_identifier(o.id,child.id,false)
      OR (mirv_agent.asset_observation_relation(o.id,child.id)<>'foreign'
       AND mirv_agent.component_payload_key(o.id)=mirv_agent.component_asset_key(child.id))))
   THEN CONTINUE; END IF;
   IF EXISTS(SELECT 1 FROM mirv_agent.inventory_suggestions g
    WHERE g.org_id=p_org AND g.asset_id=child.id AND g.operation='move_component'
     AND g.source_host_id=host.id AND g.status='suggested') THEN CONTINUE; END IF;
   linked_obs:=NULL;
   SELECT m.observation_id INTO linked_obs FROM mirv_agent.observation_assets m
    JOIN mirv_agent.observations o ON o.id=m.observation_id AND o.org_id=m.org_id
    WHERE m.org_id=p_org AND m.asset_id=child.id AND m.removed_at IS NULL AND o.entity_kind='component'
    AND mirv_agent.observation_component_class(o.facts)='internal'
    ORDER BY o.last_seen_at DESC,o.id DESC LIMIT 1;
   IF linked_obs IS NULL THEN
    SELECT o.id INTO linked_obs FROM mirv_agent.observations o
     WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM sys.agent_id AND o.entity_kind='component'
     AND mirv_agent.observation_component_class(o.facts)='internal'
      AND mirv_agent.asset_observation_compatible(o.id,child.id,false)
      AND EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
       WHERE i.observation_id=o.id AND i.org_id=p_org AND i.strength='strong'
        AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,child.serial_number,child.inventory_number))
     ORDER BY o.last_seen_at DESC,o.id DESC LIMIT 1;
   END IF;
   IF linked_obs IS NULL THEN
    SELECT o.id INTO linked_obs FROM mirv_agent.observations o
     WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM sys.agent_id AND o.entity_kind='component'
     AND mirv_agent.observation_component_class(o.facts)='internal'
      AND mirv_agent.component_payload_key(o.id)=mirv_agent.component_asset_key(child.id)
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

REVOKE ALL ON FUNCTION mirv_agent.observation_is_virtual_nic(jsonb),
 mirv_agent.observation_component_class(jsonb),
 mirv_agent.peripheral_kind(jsonb),
 mirv_agent.observation_is_internal_component(jsonb),
 mirv_agent.component_identity_label(jsonb),
 mirv_agent.observations_material_class_guard(),
 mirv_agent.system_asset_candidates(uuid,uuid),
 mirv_agent.peripheral_candidates(uuid,uuid),
 mirv_agent.peripheral_asset_fields(uuid),
 mirv_agent.component_adopt_preview(uuid,uuid,uuid),
 mirv_agent.discovered_systems(bytea,uuid,text,text,integer),
 mirv_agent.discovered_components(bytea,uuid,text,text,integer),
 mirv_agent.discovered_detail(bytea,uuid),
 mirv_agent.discovered_adoption_preview(bytea,uuid,uuid),
 mirv_agent.discovered_adopt(bytea,uuid,uuid,jsonb,jsonb,text,integer)
 FROM PUBLIC,mirv_runtime;
REVOKE ALL ON FUNCTION mirv_inv.primary_inventory(text,uuid,uuid,uuid,jsonb,jsonb),
 mirv_inv.link_catalog(uuid,uuid),
 mirv_inv.asset_agent_context(bytea,uuid)
 FROM PUBLIC,mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_agent.discovered_systems(bytea,uuid,text,text,integer),
 mirv_agent.discovered_components(bytea,uuid,text,text,integer),
 mirv_agent.discovered_detail(bytea,uuid),
 mirv_agent.discovered_adoption_preview(bytea,uuid,uuid),
 mirv_agent.discovered_adopt(bytea,uuid,uuid,jsonb,jsonb,text,integer),
 mirv_inv.asset_agent_context(bytea,uuid) TO mirv_runtime;
