-- TMS #296: Inventory equipment identifier uniqueness and shared matching rules.
-- Manufacturer and component type become explicit identity fields. Serial is
-- unique per organization, equipment kind/component type and normalized
-- manufacturer; inventory number is unique per organization. Existing duplicate
-- rows are preserved and flagged for manual correction, never merged/deleted.
ALTER TABLE mirv_inv.assets
 ADD COLUMN manufacturer text NOT NULL DEFAULT '' CHECK(length(manufacturer)<=255),
 ADD COLUMN component_type text NOT NULL DEFAULT ''
  CHECK(component_type IN ('','disk','cpu','memory_module','nic','gpu','monitor','peripheral','baseboard','chassis')),
 ADD COLUMN serial_conflict boolean NOT NULL DEFAULT false,
 ADD COLUMN inventory_conflict boolean NOT NULL DEFAULT false,
 ADD CONSTRAINT inventory_component_type_check CHECK(kind='component' OR component_type='');

CREATE OR REPLACE FUNCTION mirv_agent.normalize_manufacturer(p_value text) RETURNS text
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT CASE
  WHEN p_value IS NULL OR mirv_agent.placeholder_identifier(p_value) THEN ''
  ELSE btrim(regexp_replace(lower(regexp_replace(btrim(p_value),'[[:punct:]]+',' ','g')),
   '[[:space:]]+',' ','g'))
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.clean_manufacturer(p_value text) RETURNS text
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT CASE
  WHEN p_value IS NULL OR mirv_agent.placeholder_identifier(p_value) THEN ''
  ELSE left(btrim(p_value),255)
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.observation_manufacturer_value(p_facts jsonb) RETURNS text
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT mirv_agent.clean_manufacturer(coalesce(
  nullif(btrim(coalesce(p_facts->>'manufacturer','')),''),
  nullif(btrim(coalesce(p_facts->>'vendor','')),''),''))
$$;

CREATE OR REPLACE FUNCTION mirv_agent.observation_manufacturer(p_facts jsonb) RETURNS text
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT mirv_agent.normalize_manufacturer(mirv_agent.observation_manufacturer_value(p_facts))
$$;

CREATE OR REPLACE FUNCTION mirv_agent.observation_component_type(p_facts jsonb) RETURNS text
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT CASE WHEN lower(btrim(coalesce(p_facts->>'component',''))) IN
  ('disk','cpu','memory_module','nic','gpu','monitor','peripheral','baseboard','chassis')
  THEN lower(btrim(coalesce(p_facts->>'component',''))) ELSE '' END
$$;

-- Classify the relationship between an observation and an Inventory card:
-- compatible (same known type/manufacturer; missing values on both sides are
-- not invented), uncertain (missing discriminator), or foreign (known conflict).
CREATE OR REPLACE FUNCTION mirv_agent.asset_observation_relation(p_obs uuid,p_asset uuid) RETURNS text
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT CASE
  WHEN o.id IS NULL OR a.id IS NULL THEN 'foreign'
  WHEN o.entity_kind='system' AND a.kind NOT IN ('server','pc','network','peripheral') THEN 'foreign'
  WHEN o.entity_kind='component' AND a.kind<>'component' THEN 'foreign'
  WHEN o.entity_kind='component' THEN
   CASE
    WHEN mirv_agent.observation_component_type(o.facts)<>'' AND a.component_type<>''
     AND mirv_agent.observation_component_type(o.facts)=a.component_type THEN
     CASE
      WHEN (mirv_agent.observation_manufacturer(o.facts)='' AND mirv_agent.normalize_manufacturer(a.manufacturer)='')
       OR (mirv_agent.observation_manufacturer(o.facts)<>'' AND mirv_agent.observation_manufacturer(o.facts)=mirv_agent.normalize_manufacturer(a.manufacturer))
      THEN 'compatible'
      WHEN mirv_agent.observation_manufacturer(o.facts)<>'' AND mirv_agent.normalize_manufacturer(a.manufacturer)<>''
       AND mirv_agent.observation_manufacturer(o.facts)<>mirv_agent.normalize_manufacturer(a.manufacturer)
      THEN 'foreign'
      ELSE 'uncertain' END
    WHEN (mirv_agent.observation_component_type(o.facts)<>'' AND a.component_type<>''
      AND mirv_agent.observation_component_type(o.facts)<>a.component_type)
     OR (mirv_agent.observation_manufacturer(o.facts)<>'' AND mirv_agent.normalize_manufacturer(a.manufacturer)<>''
      AND mirv_agent.observation_manufacturer(o.facts)<>mirv_agent.normalize_manufacturer(a.manufacturer))
    THEN 'foreign'
    ELSE 'uncertain'
   END
  ELSE
   CASE
    WHEN (mirv_agent.observation_manufacturer(o.facts)='' AND mirv_agent.normalize_manufacturer(a.manufacturer)='')
     OR (mirv_agent.observation_manufacturer(o.facts)<>'' AND mirv_agent.observation_manufacturer(o.facts)=mirv_agent.normalize_manufacturer(a.manufacturer))
    THEN 'compatible'
    WHEN mirv_agent.observation_manufacturer(o.facts)<>'' AND mirv_agent.normalize_manufacturer(a.manufacturer)<>''
     AND mirv_agent.observation_manufacturer(o.facts)<>mirv_agent.normalize_manufacturer(a.manufacturer) THEN 'foreign'
    ELSE 'uncertain'
   END
 END
 FROM mirv_agent.observations o
 JOIN mirv_inv.assets a ON a.id=p_asset AND a.org_id=o.org_id
 WHERE o.id=p_obs
$$;

CREATE OR REPLACE FUNCTION mirv_agent.asset_observation_compatible(p_obs uuid,p_asset uuid,p_strong boolean) RETURNS boolean
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT coalesce((SELECT CASE WHEN p_strong THEN mirv_agent.asset_observation_relation(p_obs,p_asset)='compatible'
  ELSE mirv_agent.asset_observation_relation(p_obs,p_asset)<>'foreign' END),false)
$$;

CREATE OR REPLACE FUNCTION mirv_agent.observation_asset_has_identifier(p_obs uuid,p_asset uuid,p_strong_only boolean) RETURNS boolean
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT EXISTS(
  SELECT 1 FROM mirv_agent.observation_identifiers i
  JOIN mirv_inv.assets a ON a.id=p_asset AND a.org_id=i.org_id
  WHERE i.observation_id=p_obs
   AND (NOT p_strong_only OR i.strength='strong')
   AND i.value_normalized<>''
   AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,a.serial_number,a.inventory_number)
 )
$$;

-- Mark every row in an existing duplicate group as conflicted. No row is
-- deleted, merged or rewritten; partial unique indexes exclude these rows
-- until an operator resolves the identifier with normal card editing.
WITH serial_groups AS (
 SELECT id FROM (
  SELECT id,count(*) OVER (PARTITION BY org_id,kind,component_type,
   mirv_agent.normalize_manufacturer(manufacturer),
   mirv_agent.normalize_identifier('serial',serial_number)) n
  FROM mirv_inv.assets
  WHERE org_id IS NOT NULL AND mirv_agent.normalize_identifier('serial',serial_number)<>''
 ) x WHERE n>1
)
UPDATE mirv_inv.assets a SET serial_conflict=true FROM serial_groups g WHERE a.id=g.id;

WITH inventory_groups AS (
 SELECT id FROM (
  SELECT id,count(*) OVER (PARTITION BY org_id,
   mirv_agent.normalize_identifier('inventory_number',inventory_number)) n
  FROM mirv_inv.assets
  WHERE org_id IS NOT NULL AND mirv_agent.normalize_identifier('inventory_number',inventory_number)<>''
 ) x WHERE n>1
)
UPDATE mirv_inv.assets a SET inventory_conflict=true FROM inventory_groups g WHERE a.id=g.id;

CREATE UNIQUE INDEX inv_assets_serial_unique ON mirv_inv.assets(
 org_id,kind,component_type,mirv_agent.normalize_manufacturer(manufacturer),
 mirv_agent.normalize_identifier('serial',serial_number))
WHERE org_id IS NOT NULL AND NOT serial_conflict
 AND mirv_agent.normalize_identifier('serial',serial_number)<>'';
CREATE UNIQUE INDEX inv_assets_inventory_unique ON mirv_inv.assets(
 org_id,mirv_agent.normalize_identifier('inventory_number',inventory_number))
WHERE org_id IS NOT NULL AND NOT inventory_conflict
 AND mirv_agent.normalize_identifier('inventory_number',inventory_number)<>'';

CREATE FUNCTION mirv_inv.assets_identity_guard() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE s_key text; i_key text; m_key text; n integer; preserve boolean;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420112);
 s_key:=mirv_agent.normalize_identifier('serial',NEW.serial_number);
 m_key:=mirv_agent.normalize_manufacturer(NEW.manufacturer);
 IF NEW.org_id IS NULL OR s_key='' THEN NEW.serial_conflict:=false;
 ELSE
  preserve:=TG_OP='UPDATE' AND OLD.serial_conflict AND OLD.org_id=NEW.org_id
   AND OLD.kind=NEW.kind AND OLD.component_type=NEW.component_type
   AND mirv_agent.normalize_manufacturer(OLD.manufacturer)=m_key
   AND mirv_agent.normalize_identifier('serial',OLD.serial_number)=s_key;
  SELECT count(*) INTO n FROM mirv_inv.assets a
   WHERE a.id<>NEW.id AND a.org_id=NEW.org_id AND a.kind=NEW.kind
    AND mirv_agent.normalize_manufacturer(a.manufacturer)=m_key
    AND mirv_agent.normalize_identifier('serial',a.serial_number)=s_key
    AND (NEW.kind<>'component' OR a.component_type=NEW.component_type
     OR a.component_type='' OR NEW.component_type='');
  IF n>0 THEN
   IF preserve THEN NEW.serial_conflict:=true;
   ELSE RAISE EXCEPTION 'duplicate serial number' USING ERRCODE='M0040'; END IF;
  ELSE NEW.serial_conflict:=false; END IF;
 END IF;
 i_key:=mirv_agent.normalize_identifier('inventory_number',NEW.inventory_number);
 IF NEW.org_id IS NULL OR i_key='' THEN NEW.inventory_conflict:=false;
 ELSE
  preserve:=TG_OP='UPDATE' AND OLD.inventory_conflict AND OLD.org_id=NEW.org_id
   AND mirv_agent.normalize_identifier('inventory_number',OLD.inventory_number)=i_key;
  SELECT count(*) INTO n FROM mirv_inv.assets a
   WHERE a.id<>NEW.id AND a.org_id=NEW.org_id
    AND mirv_agent.normalize_identifier('inventory_number',a.inventory_number)=i_key;
  IF n>0 THEN
   IF preserve THEN NEW.inventory_conflict:=true;
   ELSE RAISE EXCEPTION 'duplicate inventory number' USING ERRCODE='M0041'; END IF;
  ELSE NEW.inventory_conflict:=false; END IF;
 END IF;
 RETURN NEW;
 END
$$;
CREATE TRIGGER inventory_identity_guard BEFORE INSERT OR UPDATE ON mirv_inv.assets
 FOR EACH ROW EXECUTE FUNCTION mirv_inv.assets_identity_guard();

CREATE OR REPLACE FUNCTION mirv_inv.write_base(p_token bytea,p_org uuid,p_id uuid,p_action text,p_version integer,p_key text,p_fields jsonb) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; role_name text; a mirv_inv.assets%ROWTYPE; f record; ref record; book uuid; target uuid;
 prior bytea; fp bytea; result jsonb; prior_asset uuid;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 role_name:=mirv_dir.org_role(actor,p_org);
 IF actor IS NULL OR role_name IS NULL OR role_name NOT IN ('owner','admin','editor')
 OR (p_action='assign' AND role_name NOT IN ('owner','admin'))
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_action IS NULL OR p_action NOT IN ('create','update','archive','restore','assign')
 OR p_version IS NULL OR p_version NOT BETWEEN 0 AND 2147483646
 OR (p_action='create' AND (p_id IS NOT NULL OR p_version<>0))
 OR (p_action<>'create' AND (p_id IS NULL OR p_version<1))
 OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
 OR p_fields IS NULL OR jsonb_typeof(p_fields)<>'object'
 OR (p_action NOT IN ('create','update') AND p_fields<>'{}'::jsonb)
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_each(p_fields) e WHERE e.key NOT IN
 ('name','kind','inventory_number','serial_number','manufacturer','component_type','allocation','condition','accounting','obsolescence','supplier','purchased_on','warranty_until','notes','department_id','location_id','user_id','responsible_id','software_version','license_type','license_seats','license_until')
 OR jsonb_typeof(e.value) NOT IN ('string','null'))
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 fp:=sha256(convert_to(jsonb_build_array(p_org,p_id,p_action,p_version,p_fields)::text,'UTF8'));
 SELECT r.fingerprint,r.result,r.asset_id INTO prior,result,prior_asset FROM mirv_inv.requests r WHERE actor_id=actor AND request_key=p_key;
 IF FOUND THEN
 IF prior<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
 IF NOT EXISTS(SELECT 1 FROM mirv_inv.assets WHERE id=prior_asset AND org_id=p_org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 RETURN result;
 END IF;
 IF p_action<>'create' THEN
 SELECT * INTO a FROM mirv_inv.assets WHERE id=p_id AND ((p_action='assign' AND org_id IS NULL AND custodian_id=actor) OR (p_action<>'assign' AND org_id=p_org)) FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF a.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 END IF;
 IF p_action IN ('create','update') THEN
 IF p_action='update' AND a.archived_at IS NOT NULL THEN RAISE EXCEPTION 'archived' USING ERRCODE='M0014'; END IF;
 SELECT btrim(x.name) AS name,x.kind,coalesce(x.inventory_number,'') AS inventory_number,coalesce(x.serial_number,'') AS serial_number,
 CASE WHEN p_fields ? 'manufacturer' THEN btrim(coalesce(x.manufacturer,'')) WHEN p_action='update' THEN coalesce(a.manufacturer,'') ELSE '' END AS manufacturer,
 CASE WHEN p_fields ? 'component_type' THEN lower(btrim(coalesce(x.component_type,''))) WHEN p_action='update' AND coalesce(x.kind,'')='component' THEN coalesce(a.component_type,'') ELSE '' END AS component_type,
 coalesce(x.allocation,'service') AS allocation,coalesce(x.condition,'unknown') AS condition,coalesce(x.accounting,'unrecorded') AS accounting,coalesce(x.obsolescence,'unknown') AS obsolescence,
 coalesce(x.supplier,'') AS supplier,x.purchased_on,x.warranty_until,coalesce(x.notes,'') AS notes,x.department_id,x.location_id,x.user_id,x.responsible_id,
 CASE WHEN p_fields ? 'software_version' THEN coalesce(x.software_version,'') ELSE coalesce(a.software_version,'') END AS software_version,
 CASE WHEN p_fields ? 'license_type' THEN coalesce(x.license_type,'') ELSE coalesce(a.license_type,'') END AS license_type,
 CASE WHEN p_fields ? 'license_seats' THEN x.license_seats ELSE a.license_seats END AS license_seats,
 CASE WHEN p_fields ? 'license_until' THEN x.license_until ELSE a.license_until END AS license_until INTO f
 FROM jsonb_to_record(p_fields) AS x(name text,kind text,inventory_number text,serial_number text,manufacturer text,component_type text,allocation text,condition text,accounting text,obsolescence text,supplier text,purchased_on date,warranty_until date,notes text,department_id uuid,location_id uuid,user_id uuid,responsible_id uuid,software_version text,license_type text,license_seats integer,license_until date);
 IF f.name IS NULL OR length(f.name) NOT BETWEEN 1 AND 255 OR f.kind IS NULL OR f.kind NOT IN ('server','pc','network','peripheral','vm','software','component')
 OR length(f.software_version)>128 OR length(f.license_type)>128 OR (f.license_seats IS NOT NULL AND f.license_seats NOT BETWEEN 1 AND 1000000)
 OR (f.license_until IS NOT NULL AND f.license_until NOT BETWEEN '0001-01-01' AND '9999-12-31')
 OR (f.kind<>'software' AND (f.software_version<>'' OR f.license_type<>'' OR f.license_seats IS NOT NULL OR f.license_until IS NOT NULL))
 OR length(f.inventory_number)>128 OR length(f.serial_number)>128 OR length(f.manufacturer)>255
 OR f.component_type NOT IN ('','disk','cpu','memory_module','nic','gpu','monitor','peripheral','baseboard','chassis')
 OR (f.kind<>'component' AND f.component_type<>'')
 OR length(f.supplier)>255 OR length(f.notes)>4000
 OR f.allocation NOT IN ('service','warehouse','reserve','repair') OR f.condition NOT IN ('unknown','working','faulty','irreparable')
 OR f.accounting NOT IN ('unrecorded','booked','written_off') OR f.obsolescence NOT IN ('unknown','current','obsolete')
 OR (f.purchased_on IS NOT NULL AND f.purchased_on NOT BETWEEN '0001-01-01' AND '9999-12-31')
 OR (f.warranty_until IS NOT NULL AND f.warranty_until NOT BETWEEN '0001-01-01' AND '9999-12-31')
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF coalesce(f.department_id,f.location_id,f.user_id,f.responsible_id) IS NOT NULL THEN
 SELECT id INTO book FROM mirv_dir.books WHERE org_id=p_org;
 FOR ref IN SELECT * FROM (VALUES (f.department_id,a.department_id,'department'),(f.location_id,a.location_id,'location'),(f.user_id,a.user_id,'staff'),(f.responsible_id,a.responsible_id,'staff')) v(id,old_id,kind) LOOP
 IF ref.id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM mirv_dir.records r WHERE r.id=ref.id AND r.book_id=book AND r.kind=ref.kind AND (r.archived_at IS NULL OR (p_action='update' AND ref.id=ref.old_id)))
 THEN RAISE EXCEPTION 'invalid directory reference' USING ERRCODE='M0025'; END IF;
 END LOOP;
 END IF;
 IF p_action='create' THEN
 INSERT INTO mirv_inv.assets(org_id,name,kind,inventory_number,serial_number,manufacturer,component_type,allocation,condition,accounting,obsolescence,supplier,purchased_on,warranty_until,notes,dir_book_id,department_id,location_id,user_id,responsible_id,software_version,license_type,license_seats,license_until)
 VALUES(p_org,f.name,f.kind,f.inventory_number,f.serial_number,f.manufacturer,f.component_type,f.allocation,f.condition,f.accounting,f.obsolescence,f.supplier,f.purchased_on,f.warranty_until,f.notes,book,f.department_id,f.location_id,f.user_id,f.responsible_id,f.software_version,f.license_type,f.license_seats,f.license_until) RETURNING id INTO target;
 ELSE
 UPDATE mirv_inv.assets SET name=f.name,kind=f.kind,inventory_number=f.inventory_number,serial_number=f.serial_number,manufacturer=f.manufacturer,component_type=f.component_type,allocation=f.allocation,condition=f.condition,accounting=f.accounting,obsolescence=f.obsolescence,supplier=f.supplier,purchased_on=f.purchased_on,warranty_until=f.warranty_until,notes=f.notes,dir_book_id=book,department_id=f.department_id,location_id=f.location_id,user_id=f.user_id,responsible_id=f.responsible_id,software_version=f.software_version,license_type=f.license_type,license_seats=f.license_seats,license_until=f.license_until,version=version+1,updated_at=clock_timestamp() WHERE id=p_id;
 target:=p_id;
 END IF;
 ELSIF p_action='archive' AND a.archived_at IS NULL THEN
 UPDATE mirv_inv.assets SET archived_at=clock_timestamp(),updated_at=clock_timestamp(),version=version+1 WHERE id=p_id;target:=p_id;
 ELSIF p_action='restore' AND a.archived_at IS NOT NULL THEN
 UPDATE mirv_inv.assets SET archived_at=NULL,updated_at=clock_timestamp(),version=version+1 WHERE id=p_id;target:=p_id;
 ELSIF p_action='assign' THEN
 UPDATE mirv_inv.assets SET org_id=p_org,custodian_id=NULL,version=version+1,updated_at=clock_timestamp() WHERE id=p_id;target:=p_id;
 ELSE RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 PERFORM mirv_inv.append_history(target,actor,p_action);
 SELECT jsonb_build_object('id',id,'version',version) INTO result FROM mirv_inv.assets WHERE id=target;
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id) VALUES(p_org,actor,'inventory.'||p_action,'asset',target);
 INSERT INTO mirv_inv.requests VALUES(actor,p_key,fp,target,result);
 RETURN result;
 END
$$;

CREATE OR REPLACE FUNCTION mirv_inv.stock_write(p_token bytea,p_org uuid,p_id uuid,p_version integer,p_key text,p_action text,p_fields jsonb) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; role_name text; i mirv_inv.stock_items%ROWTYPE; dest mirv_inv.stock_items%ROWTYPE; l mirv_inv.stock_lots%ROWTYPE; host mirv_inv.assets%ROWTYPE; past mirv_inv.stock_events%ROWTYPE;
 fp bytea; prior mirv_inv.stock_requests%ROWTYPE; result jsonb; event jsonb; allocations jsonb:='[]'; new_id uuid; asset_id uuid; event_id uuid; target_item uuid;
 selected_lot uuid; loc uuid; loc_label text; q numeric; remaining numeric; take numeric; before_qty numeric; total numeric; returned numeric;
 unit_name text; name_val text; note text; supplier_val text; minimum_val numeric; day date; other_org uuid; target_ver integer; host_id uuid; kind_val text; match_count integer; new_destination boolean:=false;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 role_name:=mirv_dir.org_role(actor,p_org);
 IF actor IS NULL OR role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' OR p_version IS NULL OR p_version NOT BETWEEN 0 AND 2147483646 OR p_action IS NULL OR p_action NOT IN ('create','update','receive','consume','return','move','adjust','extract','dispose','archive','restore','assign') OR p_fields IS NULL OR jsonb_typeof(p_fields)<>'object'
 OR (p_action='create')<>(p_id IS NULL) OR (p_action='create')<>(p_version=0) THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_each(p_fields) e WHERE jsonb_typeof(e.value) NOT IN ('string','null') OR e.key NOT IN ('name','unit','minimum','notes','quantity','lot_id','location_id','supplier','date','return_event_id','target_item_id','target_version','target_org_id','host_id','host_version','serial_number','manufacturer','component_type','disposition','recipient')) THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('stock',p_org,p_id,p_version,p_action,p_fields)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_inv.stock_requests WHERE actor_id=actor AND request_key=p_key;
 IF FOUND THEN
  IF prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  IF NOT EXISTS(SELECT 1 FROM mirv_inv.stock_items WHERE id=prior.item_id AND org_id=p_org) OR (prior.target_item_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM mirv_inv.stock_items WHERE id=prior.target_item_id AND mirv_dir.org_role(actor,org_id) IN ('owner','admin','editor'))) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
  RETURN prior.result;
 END IF;
 note:=coalesce(p_fields->>'notes',''); IF length(note)>4000 THEN RAISE EXCEPTION 'invalid notes' USING ERRCODE='22023'; END IF;
 IF p_action='create' THEN
  unit_name:=p_fields->>'unit'; name_val:=btrim(coalesce(p_fields->>'name',''));
  IF unit_name IS NULL OR unit_name NOT IN ('piece','meter','kilogram','liter','pack') OR length(name_val) NOT BETWEEN 1 AND 255 THEN RAISE EXCEPTION 'invalid item' USING ERRCODE='22023'; END IF;
  minimum_val:=CASE WHEN nullif(p_fields->>'minimum','') IS NOT NULL THEN mirv_inv.stock_amount(p_fields->>'minimum',unit_name,true) END;
  INSERT INTO mirv_inv.stock_items(org_id,name,unit,minimum,notes) VALUES(p_org,name_val,unit_name,minimum_val,note) RETURNING * INTO i;
  event:=jsonb_build_object('name',i.name,'unit',i.unit,'minimum',i.minimum::text,'notes',i.notes);
 ELSE
  SELECT * INTO i FROM mirv_inv.stock_items WHERE id=p_id AND ((p_action='assign' AND org_id IS NULL AND custodian_id=actor AND role_name IN ('owner','admin')) OR (p_action<>'assign' AND org_id=p_org)) FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
  IF i.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
  IF i.archived_at IS NOT NULL AND p_action NOT IN ('restore','assign') THEN RAISE EXCEPTION 'archived' USING ERRCODE='M0014'; END IF;
  SELECT coalesce(sum(quantity),0) INTO total FROM mirv_inv.stock_lots WHERE item_id=i.id;
  event:=jsonb_build_object('notes',note);
  IF p_action='update' THEN
   name_val:=btrim(coalesce(p_fields->>'name',''));
   IF length(name_val) NOT BETWEEN 1 AND 255 OR (p_fields ? 'unit' AND p_fields->>'unit' IS DISTINCT FROM i.unit) THEN RAISE EXCEPTION 'invalid item' USING ERRCODE='22023'; END IF;
   minimum_val:=CASE WHEN nullif(p_fields->>'minimum','') IS NOT NULL THEN mirv_inv.stock_amount(p_fields->>'minimum',i.unit,true) END;
   UPDATE mirv_inv.stock_items SET name=name_val,minimum=minimum_val,notes=note WHERE id=i.id;
   event:=event||jsonb_build_object('name',name_val,'minimum',minimum_val::text);
  ELSIF p_action='archive' THEN
   IF total<>0 THEN RAISE EXCEPTION 'stock remains' USING ERRCODE='M0014'; END IF;
   UPDATE mirv_inv.stock_items SET archived_at=clock_timestamp() WHERE id=i.id;
  ELSIF p_action='restore' THEN
   IF i.archived_at IS NULL THEN RAISE EXCEPTION 'not archived' USING ERRCODE='M0014'; END IF;
   UPDATE mirv_inv.stock_items SET archived_at=NULL WHERE id=i.id;
  ELSIF p_action='assign' THEN
   UPDATE mirv_inv.stock_items SET org_id=p_org,custodian_id=NULL WHERE id=i.id;
  ELSE
   q:=mirv_inv.stock_amount(p_fields->>'quantity',i.unit,p_action='adjust');
   selected_lot:=nullif(p_fields->>'lot_id','')::uuid; loc:=nullif(p_fields->>'location_id','')::uuid;
   IF coalesce(p_fields->>'date','') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' THEN RAISE EXCEPTION 'invalid date' USING ERRCODE='22023'; END IF;
   day:=(p_fields->>'date')::date;
   IF day NOT BETWEEN '0001-01-01' AND '9999-12-31' THEN RAISE EXCEPTION 'invalid date' USING ERRCODE='22023'; END IF;
   event:=event||jsonb_build_object('quantity',q::text,'date',day);
   IF p_action='receive' OR p_action='return' THEN
    loc_label:=mirv_inv.stock_location(p_org,loc); supplier_val:=btrim(coalesce(p_fields->>'supplier',''));
    IF length(supplier_val)>255 THEN RAISE EXCEPTION 'invalid supplier' USING ERRCODE='22023'; END IF;
    IF p_action='return' THEN
     SELECT * INTO past FROM mirv_inv.stock_events WHERE id=nullif(p_fields->>'return_event_id','')::uuid AND item_id=i.id AND org_id=i.org_id AND action='consume';
     IF NOT FOUND THEN RAISE EXCEPTION 'invalid return' USING ERRCODE='M0014'; END IF;
     SELECT coalesce(sum((data->>'quantity')::numeric),0) INTO returned FROM mirv_inv.stock_events WHERE item_id=i.id AND action='return' AND data->>'return_event_id'=past.id::text;
     IF returned+q>(past.data->>'quantity')::numeric THEN RAISE EXCEPTION 'return exceeds consumed' USING ERRCODE='M0014'; END IF;
     event:=event||jsonb_build_object('return_event_id',past.id);
    END IF;
    INSERT INTO mirv_inv.stock_lots(item_id,received_on,supplier,location_id,location_label,quantity,initial_quantity)
    VALUES(i.id,day,supplier_val,loc,loc_label,q,q) RETURNING id INTO new_id;
    event:=event||jsonb_build_object('lot_id',new_id,'location',loc_label,'supplier',supplier_val);
   ELSIF p_action='adjust' THEN
    SELECT * INTO l FROM mirv_inv.stock_lots WHERE id=selected_lot AND item_id=i.id FOR UPDATE;
    IF NOT FOUND OR btrim(note)='' THEN RAISE EXCEPTION 'lot and reason required' USING ERRCODE='22023'; END IF;
    UPDATE mirv_inv.stock_lots SET quantity=q WHERE id=l.id;
    event:=event||jsonb_build_object('lot_id',l.id,'before',l.quantity::text,'delta',(q-l.quantity)::text);
   ELSE
    IF p_action='extract' THEN
     IF i.unit<>'piece' OR q<>1 OR length(coalesce(p_fields->>'serial_number',''))>128
      OR length(coalesce(p_fields->>'manufacturer',''))>255
      OR lower(btrim(coalesce(p_fields->>'component_type',''))) NOT IN ('','disk','cpu','memory_module','nic','gpu','monitor','peripheral','baseboard','chassis')
     THEN RAISE EXCEPTION 'invalid extraction' USING ERRCODE='22023'; END IF;
     host_id:=nullif(p_fields->>'host_id','')::uuid;
     IF host_id IS NOT NULL THEN
      SELECT * INTO host FROM mirv_inv.assets WHERE id=host_id AND org_id=p_org AND archived_at IS NULL AND disposition='retained' AND kind IN ('server','pc','network','peripheral') FOR UPDATE;
      IF NOT FOUND THEN RAISE EXCEPTION 'invalid host' USING ERRCODE='M0025'; END IF;
      IF host.version IS DISTINCT FROM (p_fields->>'host_version')::integer THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
     END IF;
    ELSIF p_action='move' THEN
     target_item:=nullif(p_fields->>'target_item_id','')::uuid;
     other_org:=nullif(p_fields->>'target_org_id','')::uuid;
     IF other_org IS NOT NULL AND coalesce(mirv_dir.org_role(actor,other_org),'') NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
     IF target_item IS NOT NULL AND target_item<>i.id THEN
      SELECT * INTO dest FROM mirv_inv.stock_items WHERE id=target_item AND org_id IS NOT NULL AND archived_at IS NULL FOR UPDATE;
      IF NOT FOUND OR coalesce(mirv_dir.org_role(actor,dest.org_id),'') NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
      IF other_org IS NOT NULL AND dest.org_id<>other_org THEN RAISE EXCEPTION 'incompatible destination' USING ERRCODE='M0014'; END IF;
      IF dest.version IS DISTINCT FROM (p_fields->>'target_version')::integer THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
      IF dest.unit<>i.unit OR lower(btrim(dest.name))<>lower(btrim(i.name)) THEN RAISE EXCEPTION 'incompatible destination' USING ERRCODE='M0014'; END IF;
     ELSIF other_org IS NULL OR other_org=i.org_id THEN
      target_item:=NULL; dest:=i;
     ELSE
      IF target_item IS NOT NULL OR p_fields->>'target_version' IS NOT NULL THEN RAISE EXCEPTION 'invalid destination' USING ERRCODE='22023'; END IF;
      SELECT count(*) INTO match_count FROM mirv_inv.stock_items WHERE org_id=other_org AND archived_at IS NULL AND unit=i.unit AND lower(btrim(name))=lower(btrim(i.name));
      IF match_count>1 THEN RAISE EXCEPTION 'ambiguous stock destination' USING ERRCODE='M0029'; END IF;
      IF match_count=1 THEN
       SELECT * INTO dest FROM mirv_inv.stock_items WHERE org_id=other_org AND archived_at IS NULL AND unit=i.unit AND lower(btrim(name))=lower(btrim(i.name)) FOR UPDATE;
      ELSE
       INSERT INTO mirv_inv.stock_items(org_id,name,unit) VALUES(other_org,i.name,i.unit) RETURNING * INTO dest;
       new_destination:=true;
      END IF;
      target_item:=dest.id;
     END IF;
     loc_label:=mirv_inv.stock_location(dest.org_id,loc);
    ELSIF p_action='dispose' THEN
     kind_val:=p_fields->>'disposition';
     IF kind_val IS NULL OR kind_val NOT IN ('sold','transferred','recycled','lost') OR length(coalesce(p_fields->>'recipient',''))>255 THEN RAISE EXCEPTION 'invalid disposition' USING ERRCODE='22023'; END IF;
     IF kind_val IN ('sold','transferred') AND btrim(coalesce(p_fields->>'recipient',''))='' THEN RAISE EXCEPTION 'recipient required' USING ERRCODE='22023'; END IF;
     event:=event||jsonb_build_object('disposition',kind_val,'recipient',coalesce(p_fields->>'recipient',''));
    END IF;
    remaining:=q;
    FOR l IN SELECT * FROM mirv_inv.stock_lots WHERE item_id=i.id AND quantity>0 AND (selected_lot IS NULL OR id=selected_lot) ORDER BY received_on,created_at,id FOR UPDATE LOOP
     take:=least(l.quantity,remaining);
     UPDATE mirv_inv.stock_lots SET quantity=quantity-take WHERE id=l.id;
     allocations:=allocations||jsonb_build_array(jsonb_build_object('lot_id',l.id,'quantity',take::text,'received_on',l.received_on,'location',l.location_label));
     IF p_action='move' THEN
      INSERT INTO mirv_inv.stock_lots(item_id,origin_id,received_on,supplier,location_id,location_label,quantity,initial_quantity)
      VALUES(dest.id,l.origin_id,l.received_on,l.supplier,loc,loc_label,take,take);
     ELSIF p_action='extract' THEN
      INSERT INTO mirv_inv.assets(org_id,name,kind,allocation,parent_id,serial_number,manufacturer,component_type,supplier,purchased_on,notes,dir_book_id,location_id)
      VALUES(p_org,i.name,'component',CASE WHEN host_id IS NULL THEN 'warehouse' ELSE 'service' END,host_id,coalesce(p_fields->>'serial_number',''),btrim(coalesce(p_fields->>'manufacturer','')),lower(btrim(coalesce(p_fields->>'component_type',''))),l.supplier,l.received_on,note,CASE WHEN host_id IS NULL THEN (SELECT book_id FROM mirv_dir.records WHERE id=l.location_id) END,CASE WHEN host_id IS NULL THEN l.location_id END) RETURNING id INTO asset_id;
      PERFORM mirv_inv.record_lifecycle(asset_id,actor,'create',jsonb_build_object('stock_item_id',i.id,'stock_lot_id',l.id,'stock_item_name',i.name,'to_parent_id',host_id,'to_parent_name',host.name));
      IF host_id IS NOT NULL THEN
       UPDATE mirv_inv.assets SET version=version+1,updated_at=clock_timestamp() WHERE id=host_id;
       PERFORM mirv_inv.record_lifecycle(host_id,actor,'component_added',jsonb_build_object('component_id',asset_id,'component_name',i.name,'stock_item_id',i.id));
      END IF;
     END IF;
     remaining:=remaining-take; EXIT WHEN remaining=0;
    END LOOP;
    IF remaining<>0 THEN RAISE EXCEPTION 'insufficient quantity' USING ERRCODE='M0028'; END IF;
    event:=event||jsonb_build_object('allocations',allocations);
    IF p_action='extract' THEN event:=event||jsonb_build_object('asset_id',asset_id,'host_id',host_id,'host_name',host.name); END IF;
    IF p_action='move' THEN
     event:=event||jsonb_build_object('destination_location',loc_label,'destination_item_id',target_item);
     IF target_item IS NOT NULL THEN
      IF NOT new_destination THEN UPDATE mirv_inv.stock_items SET version=version+1,updated_at=clock_timestamp() WHERE id=dest.id; END IF;
      PERFORM mirv_inv.stock_record(dest.id,actor,'move_in',jsonb_build_object('quantity',q::text,'date',day,'location',loc_label,'created_item',new_destination));
     END IF;
    END IF;
   END IF;
  END IF;
  UPDATE mirv_inv.stock_items SET version=version+1,updated_at=clock_timestamp() WHERE id=i.id RETURNING * INTO i;
 END IF;
 event_id:=mirv_inv.stock_record(i.id,actor,p_action,event);
 result:=jsonb_build_object('id',i.id,'version',i.version,'event_id',event_id,'asset_id',asset_id);
 INSERT INTO mirv_inv.stock_requests VALUES(actor,p_key,fp,i.id,target_item,result);
 RETURN result;
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.component_payload_key(p_obs uuid) RETURNS text
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT CASE WHEN o.id IS NULL THEN ''
  ELSE mirv_agent.observation_component_type(o.facts)||'|'||
   mirv_agent.observation_manufacturer(o.facts)||'|'||
   mirv_agent.normalize_text_key(coalesce(mirv_agent.primary_component_payload(p_obs)->>'name',''))
 END FROM mirv_agent.observations o WHERE o.id=p_obs
$$;
CREATE OR REPLACE FUNCTION mirv_agent.component_asset_key(p_asset uuid) RETURNS text
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT CASE WHEN a.id IS NULL THEN ''
  ELSE a.component_type||'|'||mirv_agent.normalize_manufacturer(a.manufacturer)||'|'||
   mirv_agent.normalize_text_key(a.name)
 END FROM mirv_inv.assets a WHERE a.id=p_asset
$$;

CREATE OR REPLACE FUNCTION mirv_agent.observation_asset_compatible(p_obs uuid,p_asset uuid) RETURNS boolean
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT EXISTS(
  SELECT 1 FROM mirv_agent.observations o
  JOIN mirv_inv.assets a ON a.id=p_asset AND a.org_id=o.org_id
  WHERE o.id=p_obs AND a.kind='component' AND a.archived_at IS NULL AND a.disposition='retained'
   AND NOT a.serial_conflict AND NOT a.inventory_conflict
   AND mirv_agent.asset_observation_relation(p_obs,p_asset)<>'foreign'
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

CREATE OR REPLACE FUNCTION mirv_agent.asset_candidates(p_org uuid,p_obs uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT coalesce(jsonb_agg(jsonb_build_object('asset_id',a.id,'name',a.name,
  'inventory_number',a.inventory_number,'serial_number',a.serial_number,
  'manufacturer',a.manufacturer,'component_type',a.component_type,
  'serial_conflict',a.serial_conflict,'inventory_conflict',a.inventory_conflict,
  'accounting',a.accounting,'archived_at',a.archived_at,'parent_id',a.parent_id)
  ORDER BY a.name,a.id),'[]'::jsonb)
 FROM mirv_inv.assets a
 WHERE a.org_id=p_org AND a.archived_at IS NULL AND a.disposition='retained'
  AND mirv_agent.asset_observation_compatible(p_obs,a.id,false)
  AND (
   EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
    WHERE i.observation_id=p_obs AND i.org_id=p_org AND i.strength='strong'
     AND i.value_normalized<>''
     AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,a.serial_number,a.inventory_number))
   OR EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
    WHERE i.observation_id=p_obs AND i.org_id=p_org AND i.strength='weak' AND i.value_normalized<>''
     AND ((i.kind IN ('hostname','fqdn','name') AND mirv_agent.normalize_text_key(a.name)=i.value_normalized)
      OR (i.kind='asset_tag' AND mirv_agent.normalize_identifier('asset_tag',a.inventory_number)=i.value_normalized)))
  )
$$;

CREATE OR REPLACE FUNCTION mirv_agent.strong_match_summary_ext(p_org uuid,p_obs uuid,p_standalone_only boolean) RETURNS jsonb
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE exact_ids uuid[]:='{}'; uncertain_ids uuid[]:='{}'; exact_multi boolean:=false;
  uncertain_multi boolean:=false; ids_all uuid[]:='{}'; state text;
 BEGIN
 WITH ids AS (
  SELECT DISTINCT i.kind,i.value_normalized
  FROM mirv_agent.observation_identifiers i
  WHERE i.observation_id=p_obs AND i.org_id=p_org AND i.strength='strong'
   AND i.value_normalized<>''
 ), matched AS (
  SELECT i.kind,i.value_normalized,a.id,a.serial_conflict,a.inventory_conflict,
   mirv_agent.asset_observation_relation(p_obs,a.id) rel,
   mirv_agent.asset_observation_compatible(p_obs,a.id,true) compat
  FROM ids i
  JOIN mirv_inv.assets a ON a.org_id=p_org AND a.archived_at IS NULL AND a.disposition='retained'
   AND (NOT p_standalone_only OR a.parent_id IS NULL)
   AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,a.serial_number,a.inventory_number)
 ), exact AS (
  SELECT kind,value_normalized,id FROM matched
  WHERE compat AND NOT serial_conflict AND NOT inventory_conflict
 ), exact_by_id AS (
  SELECT kind,value_normalized,array_agg(DISTINCT id ORDER BY id) asset_ids FROM exact GROUP BY 1,2
 ), uncertain AS (
  SELECT DISTINCT id FROM matched
  WHERE NOT (compat AND NOT serial_conflict AND NOT inventory_conflict)
   AND (rel='uncertain' OR serial_conflict OR inventory_conflict
    OR (kind='inventory_number' AND rel='foreign'))
 )
 SELECT coalesce(bool_or(cardinality(asset_ids)>1),false),
  coalesce(array_agg(DISTINCT x ORDER BY x),'{}'::uuid[]),
  (SELECT coalesce(array_agg(id ORDER BY id),'{}'::uuid[]) FROM uncertain)
 INTO exact_multi,exact_ids,uncertain_ids FROM exact_by_id CROSS JOIN LATERAL unnest(asset_ids) x;
 SELECT coalesce(array_agg(DISTINCT x ORDER BY x),'{}'::uuid[]) INTO ids_all
 FROM (SELECT unnest(exact_ids) x UNION SELECT unnest(uncertain_ids)) u;
 state:=CASE
  WHEN cardinality(exact_ids)=1 AND cardinality(uncertain_ids)=0 AND NOT exact_multi THEN 'matched'
  WHEN cardinality(exact_ids)>0 AND exact_multi THEN 'ambiguous'
  WHEN cardinality(exact_ids)>0 AND cardinality(ids_all)>1 THEN 'conflict'
  WHEN cardinality(exact_ids)=0 AND cardinality(uncertain_ids)=0 THEN 'unmatched'
  WHEN cardinality(uncertain_ids)>1 THEN 'ambiguous'
  ELSE 'conflict' END;
 RETURN jsonb_build_object('multi',exact_multi OR cardinality(uncertain_ids)>1,'asset_ids',to_jsonb(ids_all),
  'state',state);
 END
$$;

CREATE OR REPLACE FUNCTION mirv_agent.strong_match_summary(p_org uuid,p_obs uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT mirv_agent.strong_match_summary_ext(p_org,p_obs,true)
$$;

CREATE OR REPLACE FUNCTION mirv_agent.primary_host_fields(p_obs uuid) RETURNS jsonb
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE f jsonb; os_name text; kind_val text; hostname text; serial text; tag text; mfr text;
 BEGIN
 SELECT facts INTO f FROM mirv_agent.observations WHERE id=p_obs AND entity_kind='system';
 IF NOT FOUND OR f IS NULL THEN RETURN NULL; END IF;
 os_name:=lower(coalesce(f->>'os',''));
 kind_val:=CASE WHEN os_name LIKE '%server%' THEN 'server' ELSE 'pc' END;
 hostname:=btrim(coalesce(f->>'hostname',f->>'name',''));
 IF hostname='' THEN hostname:='Observed device'; END IF;
 mfr:=mirv_agent.observation_manufacturer_value(f);
 SELECT min(i.value_normalized) INTO serial FROM mirv_agent.observation_identifiers i
  WHERE i.observation_id=p_obs AND i.kind='serial' AND i.strength='strong' AND i.value_normalized<>'';
 IF coalesce(serial,'')='' THEN
  SELECT min(i.value_normalized) INTO serial FROM mirv_agent.observation_identifiers i
   WHERE i.observation_id=p_obs AND i.kind='uuid' AND i.strength='strong' AND i.value_normalized<>'';
 END IF;
 SELECT min(i.value_normalized) INTO tag FROM mirv_agent.observation_identifiers i
  WHERE i.observation_id=p_obs AND i.kind='asset_tag' AND i.value_normalized<>'';
 RETURN jsonb_build_object('name',left(hostname,255),'kind',kind_val,
  'manufacturer',left(coalesce(mfr,''),255),
  'serial_number',left(coalesce(serial,''),128),'inventory_number',left(coalesce(tag,''),128),
  'accounting','unrecorded','notes','');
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
  nullif(btrim(f->>'part_number'),''),nullif(initcap(replace(comp,'_',' ')),''),'Component');
 suffix:=coalesce(nullif(btrim(f->>'locator'),''),nullif(btrim(f->>'socket'),''),
  nullif(btrim(f->>'connector'),''));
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

CREATE OR REPLACE FUNCTION mirv_inv.primary_inventory(p_actor_type text,p_actor uuid,p_org uuid,p_host_id uuid,p_host_fields jsonb,p_components jsonb)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE host mirv_inv.assets%ROWTYPE; existing_child mirv_inv.assets%ROWTYPE;
  host_created boolean:=false; nm text; kind_val text; ser text; inv text; acc text; mfr text; ctype text; mfr_key text;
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
    WHERE e.key NOT IN ('name','kind','inventory_number','serial_number','manufacturer','accounting','notes')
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
  IF length(ser)>128 OR length(inv)>128 OR length(mfr)>255 OR acc NOT IN ('unrecorded','booked','written_off')
   OR length(coalesce(p_host_fields->>'notes',''))>4000
  THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  INSERT INTO mirv_inv.assets(org_id,name,kind,inventory_number,serial_number,manufacturer,allocation,condition,
   accounting,obsolescence,disposition,supplier,notes,origin,version,updated_at,created_at)
  VALUES(p_org,nm,kind_val,inv,ser,mfr,'service','unknown',acc,'unknown','retained','',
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

CREATE OR REPLACE FUNCTION mirv_agent.discovered_match_base(p_token bytea,p_id uuid,p_action text,p_asset uuid,p_key text,p_version integer)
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
  IF NOT mirv_agent.asset_observation_compatible(p_id,p_asset,false) THEN
   RAISE EXCEPTION 'incompatible asset type or manufacturer' USING ERRCODE='M0014'; END IF;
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
  balance numeric; serial_now text; mfr text; ctype text; valid boolean:=true; stale_reason text:='';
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
  mfr:=mirv_agent.observation_manufacturer_value(obs.facts);
  ctype:=mirv_agent.observation_component_type(obs.facts);
  IF valid AND EXISTS(
   SELECT 1 FROM mirv_inv.assets a
   WHERE a.org_id=g.org_id AND a.archived_at IS NULL AND a.disposition='retained' AND a.kind='component'
    AND mirv_agent.normalize_identifier('serial',a.serial_number)=serial_now
    AND NOT (
     (ctype<>'' AND a.component_type<>'' AND a.component_type<>ctype)
     OR (mirv_agent.normalize_manufacturer(mfr)<>'' AND mirv_agent.normalize_manufacturer(a.manufacturer)<>''
      AND mirv_agent.normalize_manufacturer(a.manufacturer)<>mirv_agent.normalize_manufacturer(mfr)))
  ) THEN valid:=false; stale_reason:='existing_component'; END IF;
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
  'manufacturer',mfr,'component_type',ctype,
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
    ORDER BY o.last_seen_at DESC,o.id DESC LIMIT 1;
   IF linked_obs IS NULL THEN
    SELECT o.id INTO linked_obs FROM mirv_agent.observations o
     WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM sys.agent_id AND o.entity_kind='component'
      AND mirv_agent.asset_observation_compatible(o.id,child.id,false)
      AND EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i
       WHERE i.observation_id=o.id AND i.org_id=p_org AND i.strength='strong'
        AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,child.serial_number,child.inventory_number))
     ORDER BY o.last_seen_at DESC,o.id DESC LIMIT 1;
   END IF;
   IF linked_obs IS NULL THEN
    SELECT o.id INTO linked_obs FROM mirv_agent.observations o
     WHERE o.org_id=p_org AND o.agent_id IS NOT DISTINCT FROM sys.agent_id AND o.entity_kind='component'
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
   ELSIF asset.serial_conflict OR asset.inventory_conflict THEN valid:=false; stale_reason:='asset_in_conflict';
   ELSE
    SELECT * INTO target_host FROM mirv_inv.assets WHERE id=g.target_host_id AND org_id=g.org_id
     AND archived_at IS NULL AND disposition='retained' AND kind IN ('server','pc','network','peripheral') FOR UPDATE;
    IF NOT FOUND THEN valid:=false; stale_reason:='target_unavailable';
    ELSIF asset.parent_id IS NOT NULL THEN valid:=false; stale_reason:='source_changed';
    ELSIF NOT (mirv_agent.asset_observation_compatible(comp.id,asset.id,false)
     AND mirv_agent.observation_asset_has_identifier(comp.id,asset.id,true))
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
   ELSIF asset.serial_conflict OR asset.inventory_conflict THEN valid:=false; stale_reason:='asset_in_conflict';
   ELSE
    SELECT * INTO source_host FROM mirv_inv.assets WHERE id=g.source_host_id AND org_id=g.org_id
     AND archived_at IS NULL AND disposition='retained' AND kind IN ('server','pc','network','peripheral') FOR UPDATE;
    IF NOT FOUND OR asset.parent_id IS DISTINCT FROM g.source_host_id THEN valid:=false; stale_reason:='source_changed';
    ELSE
     SELECT * INTO target_host FROM mirv_inv.assets WHERE id=g.target_host_id AND org_id=g.org_id
      AND archived_at IS NULL AND disposition='retained' AND kind IN ('server','pc','network','peripheral') FOR UPDATE;
     IF NOT FOUND THEN valid:=false; stale_reason:='target_unavailable';
     ELSIF NOT (mirv_agent.asset_observation_compatible(comp.id,asset.id,false)
      AND mirv_agent.observation_asset_has_identifier(comp.id,asset.id,true))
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
    ELSIF asset.serial_conflict OR asset.inventory_conflict THEN valid:=false; stale_reason:='asset_in_conflict';
    ELSIF EXISTS(SELECT 1 FROM mirv_agent.observations o
     WHERE o.org_id=g.org_id AND o.agent_id IS NOT DISTINCT FROM sys.agent_id
      AND o.last_snapshot_id=sys.last_snapshot_id AND o.entity_kind='component'
      AND o.match_state IN ('conflict','ambiguous')
      AND (EXISTS(SELECT 1 FROM mirv_agent.observation_assets m WHERE m.observation_id=o.id
           AND m.org_id=g.org_id AND m.removed_at IS NULL AND m.asset_id=asset.id)
       OR mirv_agent.observation_asset_has_identifier(o.id,asset.id,false)
       OR (mirv_agent.asset_observation_relation(o.id,asset.id)<>'foreign'
        AND mirv_agent.component_payload_key(o.id)=mirv_agent.component_asset_key(asset.id))))
    THEN valid:=false; stale_reason:='component_in_conflict';
    ELSIF EXISTS(SELECT 1 FROM mirv_agent.observations o
     WHERE o.org_id=g.org_id AND o.agent_id IS NOT DISTINCT FROM sys.agent_id
      AND o.last_snapshot_id=sys.last_snapshot_id AND o.entity_kind='component'
      AND (EXISTS(SELECT 1 FROM mirv_agent.observation_assets m WHERE m.observation_id=o.id
           AND m.org_id=g.org_id AND m.removed_at IS NULL AND m.asset_id=asset.id)
       OR (mirv_agent.asset_observation_compatible(o.id,asset.id,false)
        AND EXISTS(SELECT 1 FROM mirv_agent.observation_identifiers i WHERE i.observation_id=o.id
           AND i.org_id=g.org_id AND i.strength='strong'
           AND mirv_agent.asset_identifier_match(i.kind,i.value_normalized,asset.serial_number,asset.inventory_number)))))
    THEN valid:=false; stale_reason:='component_now_observed';
    ELSE
     SELECT count(*) INTO group_obs_count FROM mirv_agent.observations o
      WHERE o.org_id=g.org_id AND o.agent_id IS NOT DISTINCT FROM sys.agent_id
       AND o.last_snapshot_id=sys.last_snapshot_id AND o.entity_kind='component'
       AND mirv_agent.component_payload_key(o.id)=mirv_agent.component_asset_key(asset.id);
     SELECT count(*) INTO group_asset_count FROM mirv_inv.assets a
      WHERE a.org_id=g.org_id AND a.parent_id=g.source_host_id AND a.archived_at IS NULL
       AND a.disposition='retained' AND a.kind='component'
       AND mirv_agent.component_asset_key(a.id)=mirv_agent.component_asset_key(asset.id);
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
       AND NOT a.serial_conflict AND NOT a.inventory_conflict
       AND mirv_agent.asset_observation_compatible(comp.id,a.id,true)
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
          AND NOT a.serial_conflict AND NOT a.inventory_conflict
          AND mirv_agent.component_asset_key(a.id)=group_key;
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

REVOKE ALL ON FUNCTION mirv_inv.assets_identity_guard(),
 mirv_agent.asset_observation_relation(uuid,uuid),
 mirv_agent.asset_observation_compatible(uuid,uuid,boolean),
 mirv_agent.observation_asset_has_identifier(uuid,uuid,boolean),
 mirv_agent.component_asset_key(uuid),
 mirv_agent.strong_match_summary_ext(uuid,uuid,boolean)
 FROM PUBLIC,mirv_runtime;
