-- Quantitative stock is separate from individual asset identities.
-- All writes use the inventory transaction lock, optimistic versions and
-- immutable per-item events. Quantities are exact decimal strings over HTTP.
CREATE TABLE mirv_inv.stock_items (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid REFERENCES mirv.organizations(id),
 custodian_id uuid REFERENCES mirv.users(id),
 name text NOT NULL CHECK(length(btrim(name)) BETWEEN 1 AND 255),
 unit text NOT NULL CHECK(unit IN ('piece','meter','kilogram','liter','pack')),
 minimum numeric(15,3) CHECK(minimum>=0),
 notes text NOT NULL DEFAULT '' CHECK(length(notes)<=4000),
 archived_at timestamptz,
 version integer NOT NULL DEFAULT 1 CHECK(version>0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK((org_id IS NULL)<>(custodian_id IS NULL)),
 CHECK(unit NOT IN ('piece','pack') OR minimum=trunc(minimum))
);
CREATE INDEX stock_items_org ON mirv_inv.stock_items(org_id,archived_at,name,id);
CREATE INDEX stock_items_custodian ON mirv_inv.stock_items(custodian_id,archived_at,name,id) WHERE org_id IS NULL;
CREATE TABLE mirv_inv.stock_lots (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 item_id uuid NOT NULL REFERENCES mirv_inv.stock_items(id),
 origin_id uuid NOT NULL DEFAULT gen_random_uuid(),
 received_on date NOT NULL CHECK(received_on BETWEEN '0001-01-01' AND '9999-12-31'),
 supplier text NOT NULL DEFAULT '' CHECK(length(supplier)<=255),
 location_id uuid REFERENCES mirv_dir.records(id),
 location_label text NOT NULL DEFAULT '',
 quantity numeric(15,3) NOT NULL CHECK(quantity>=0),
 initial_quantity numeric(15,3) NOT NULL CHECK(initial_quantity>=0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX stock_lots_fifo ON mirv_inv.stock_lots(item_id,received_on,created_at,id);
CREATE TABLE mirv_inv.stock_events (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 item_id uuid NOT NULL REFERENCES mirv_inv.stock_items(id),
 version integer NOT NULL CHECK(version>0),
 org_id uuid,
 custodian_id uuid,
 actor_id uuid NOT NULL REFERENCES mirv.users(id),
 action text NOT NULL CHECK(action IN ('create','update','receive','consume','return','move','move_in','adjust','extract','dispose','archive','restore','detach','assign')),
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 data jsonb NOT NULL,
 UNIQUE(item_id,version),
 CHECK((org_id IS NULL)<>(custodian_id IS NULL))
);
CREATE TABLE mirv_inv.stock_requests (
 actor_id uuid NOT NULL REFERENCES mirv.users(id),
 request_key text NOT NULL,
 fingerprint bytea NOT NULL,
 item_id uuid NOT NULL,
 target_item_id uuid,
 result jsonb NOT NULL,
 PRIMARY KEY(actor_id,request_key)
);
CREATE FUNCTION mirv_inv.stock_amount(p_value text,p_unit text,p_zero boolean) RETURNS numeric
 LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog AS $$
 DECLARE q numeric;
 BEGIN
 IF p_value IS NULL OR p_value !~ '^[0-9]{1,12}(\.[0-9]{1,3})?$' THEN RAISE EXCEPTION 'invalid quantity' USING ERRCODE='22023'; END IF;
 q:=p_value::numeric;
 IF (NOT p_zero AND q=0) OR (p_unit IN ('piece','pack') AND trunc(q)<>q) THEN RAISE EXCEPTION 'invalid quantity' USING ERRCODE='22023'; END IF;
 RETURN q;
 END
$$;
CREATE FUNCTION mirv_inv.stock_json(p_id uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT (to_jsonb(i)-'custodian_id'-'minimum')||jsonb_build_object(
 'minimum',i.minimum::text,'quantity',coalesce((SELECT sum(l.quantity) FROM mirv_inv.stock_lots l WHERE l.item_id=i.id),0)::text,
 'low',i.minimum IS NOT NULL AND coalesce((SELECT sum(l.quantity) FROM mirv_inv.stock_lots l WHERE l.item_id=i.id),0)<i.minimum)
 FROM mirv_inv.stock_items i WHERE i.id=p_id
$$;
CREATE FUNCTION mirv_inv.stock_read(p_token bytea,p_org uuid,p_unassigned boolean,p_archive boolean,p_query text,p_offset integer,p_low boolean) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR (p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000 OR p_query IS NULL OR length(p_query)>255 OR p_unassigned IS NULL OR p_archive IS NULL OR p_low IS NULL OR (p_unassigned AND p_org IS NOT NULL) THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(mirv_inv.stock_json(x.id)||jsonb_build_object('role',x.role) ORDER BY x.name,x.id),'[]'::jsonb) FROM (
 SELECT i.id,i.name,mirv_inv.role_for(actor,i.org_id,i.custodian_id) role
 FROM mirv_inv.stock_items i WHERE (i.archived_at IS NOT NULL)=p_archive
 AND ((p_unassigned AND i.org_id IS NULL AND i.custodian_id=actor) OR (NOT p_unassigned AND i.org_id IS NOT NULL AND (p_org IS NULL OR i.org_id=p_org) AND mirv_dir.org_role(actor,i.org_id) IS NOT NULL))
 AND (p_query='' OR strpos(lower(i.name),lower(p_query))>0)
 AND (NOT p_low OR (i.minimum IS NOT NULL AND coalesce((SELECT sum(l.quantity) FROM mirv_inv.stock_lots l WHERE l.item_id=i.id),0)<i.minimum))
 ORDER BY i.name,i.id LIMIT 100 OFFSET p_offset) x);
 END
$$;
CREATE FUNCTION mirv_inv.stock_detail(p_token bytea,p_id uuid,p_view text,p_offset integer) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; i mirv_inv.stock_items%ROWTYPE; role_name text;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_view IS NULL OR p_view NOT IN ('detail','lots','history') OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO i FROM mirv_inv.stock_items WHERE id=p_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_inv.role_for(actor,i.org_id,i.custodian_id);
 IF role_name IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF p_view='detail' THEN RETURN mirv_inv.stock_json(i.id)||jsonb_build_object('role',role_name); END IF;
 IF p_view='lots' THEN RETURN (SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.received_on,x.created_at,x.id),'[]'::jsonb) FROM (
  SELECT l.id,l.received_on,l.supplier,l.location_id,coalesce(r.name,l.location_label) location_name,l.quantity::text quantity,l.initial_quantity::text initial_quantity,l.created_at
  FROM mirv_inv.stock_lots l LEFT JOIN mirv_dir.records r ON r.id=l.location_id WHERE l.item_id=i.id ORDER BY l.received_on,l.created_at,l.id LIMIT 100 OFFSET p_offset)x);
 END IF;
 RETURN (SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.version DESC),'[]'::jsonb) FROM (
 SELECT e.id,e.version,e.actor_id,e.action,e.occurred_at,e.data FROM mirv_inv.stock_events e WHERE e.item_id=i.id
 AND ((i.org_id IS NOT NULL AND e.org_id=i.org_id) OR e.custodian_id=actor)
 ORDER BY e.version DESC LIMIT 100 OFFSET p_offset)x);
 END
$$;
CREATE FUNCTION mirv_inv.stock_record(p_id uuid,p_actor uuid,p_action text,p_data jsonb) RETURNS uuid
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE i mirv_inv.stock_items%ROWTYPE; event_id uuid;
 BEGIN
 SELECT * INTO i FROM mirv_inv.stock_items WHERE id=p_id;
 INSERT INTO mirv_inv.stock_events(item_id,version,org_id,custodian_id,actor_id,action,data)
 VALUES(i.id,i.version,i.org_id,i.custodian_id,p_actor,p_action,p_data) RETURNING id INTO event_id;
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id)
 VALUES(i.org_id,p_actor,'inventory.stock_'||p_action,'stock_item',i.id);
 RETURN event_id;
 END
$$;
CREATE FUNCTION mirv_inv.stock_location(p_org uuid,p_location uuid) RETURNS text
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE label text;
 BEGIN
 IF p_location IS NULL THEN RETURN ''; END IF;
 SELECT r.name INTO label FROM mirv_dir.records r JOIN mirv_dir.books b ON b.id=r.book_id WHERE b.org_id=p_org AND r.id=p_location AND r.kind='location' AND r.archived_at IS NULL;
 IF NOT FOUND THEN RAISE EXCEPTION 'invalid location' USING ERRCODE='M0014'; END IF;
 RETURN label;
 END
$$;
CREATE FUNCTION mirv_inv.stock_write(p_token bytea,p_org uuid,p_id uuid,p_version integer,p_key text,p_action text,p_fields jsonb) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; role_name text; i mirv_inv.stock_items%ROWTYPE; dest mirv_inv.stock_items%ROWTYPE; l mirv_inv.stock_lots%ROWTYPE; host mirv_inv.assets%ROWTYPE; past mirv_inv.stock_events%ROWTYPE;
 fp bytea; prior mirv_inv.stock_requests%ROWTYPE; result jsonb; event jsonb; allocations jsonb:='[]'; new_id uuid; asset_id uuid; event_id uuid; target_item uuid;
 selected_lot uuid; loc uuid; loc_label text; q numeric; remaining numeric; take numeric; before_qty numeric; total numeric; returned numeric;
 unit_name text; name_val text; note text; supplier_val text; minimum_val numeric; day date; other_org uuid; target_ver integer; host_id uuid; kind_val text;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 role_name:=mirv_dir.org_role(actor,p_org);
 IF actor IS NULL OR role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' OR p_version IS NULL OR p_version NOT BETWEEN 0 AND 2147483646 OR p_action IS NULL OR p_action NOT IN ('create','update','receive','consume','return','move','adjust','extract','dispose','archive','restore','assign') OR p_fields IS NULL OR jsonb_typeof(p_fields)<>'object'
 OR (p_action='create')<>(p_id IS NULL) OR (p_action='create')<>(p_version=0) THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_each(p_fields) e WHERE jsonb_typeof(e.value) NOT IN ('string','null') OR e.key NOT IN ('name','unit','minimum','notes','quantity','lot_id','location_id','supplier','date','return_event_id','target_item_id','target_version','host_id','host_version','serial_number','disposition','recipient')) THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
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
     IF i.unit<>'piece' OR q<>1 OR length(coalesce(p_fields->>'serial_number',''))>128 THEN RAISE EXCEPTION 'invalid extraction' USING ERRCODE='22023'; END IF;
     host_id:=nullif(p_fields->>'host_id','')::uuid;
     IF host_id IS NOT NULL THEN
      SELECT * INTO host FROM mirv_inv.assets WHERE id=host_id AND org_id=p_org AND archived_at IS NULL AND disposition='retained' AND kind IN ('server','pc','network','peripheral') FOR UPDATE;
      IF NOT FOUND THEN RAISE EXCEPTION 'invalid host' USING ERRCODE='M0025'; END IF;
      IF host.version IS DISTINCT FROM (p_fields->>'host_version')::integer THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
     END IF;
    ELSIF p_action='move' THEN
     target_item:=nullif(p_fields->>'target_item_id','')::uuid;
     IF target_item IS NULL OR target_item=i.id THEN
      target_item:=NULL; dest:=i;
     ELSE
      SELECT * INTO dest FROM mirv_inv.stock_items WHERE id=target_item AND org_id IS NOT NULL AND archived_at IS NULL FOR UPDATE;
      IF NOT FOUND OR coalesce(mirv_dir.org_role(actor,dest.org_id),'') NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
      IF dest.version IS DISTINCT FROM (p_fields->>'target_version')::integer THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
      IF dest.unit<>i.unit OR lower(btrim(dest.name))<>lower(btrim(i.name)) THEN RAISE EXCEPTION 'incompatible destination' USING ERRCODE='M0014'; END IF;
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
      INSERT INTO mirv_inv.assets(org_id,name,kind,allocation,parent_id,serial_number,supplier,purchased_on,notes,dir_book_id,location_id)
      VALUES(p_org,i.name,'component',CASE WHEN host_id IS NULL THEN 'warehouse' ELSE 'service' END,host_id,coalesce(p_fields->>'serial_number',''),l.supplier,l.received_on,note,CASE WHEN host_id IS NULL THEN (SELECT book_id FROM mirv_dir.records WHERE id=l.location_id) END,CASE WHEN host_id IS NULL THEN l.location_id END) RETURNING id INTO asset_id;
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
      UPDATE mirv_inv.stock_items SET version=version+1,updated_at=clock_timestamp() WHERE id=dest.id;
      PERFORM mirv_inv.stock_record(dest.id,actor,'move_in',jsonb_build_object('quantity',q::text,'date',day,'location',loc_label));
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
REVOKE ALL ON mirv_inv.stock_items,mirv_inv.stock_lots,mirv_inv.stock_events,mirv_inv.stock_requests FROM PUBLIC,mirv_runtime;
REVOKE ALL ON FUNCTION mirv_inv.stock_amount(text,text,boolean),mirv_inv.stock_json(uuid),mirv_inv.stock_read(bytea,uuid,boolean,boolean,text,integer,boolean),mirv_inv.stock_detail(bytea,uuid,text,integer),mirv_inv.stock_record(uuid,uuid,text,jsonb),mirv_inv.stock_location(uuid,uuid),mirv_inv.stock_write(bytea,uuid,uuid,integer,text,text,jsonb) FROM PUBLIC,mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_inv.stock_read(bytea,uuid,boolean,boolean,text,integer,boolean),mirv_inv.stock_detail(bytea,uuid,text,integer),mirv_inv.stock_write(bytea,uuid,uuid,integer,text,text,jsonb) TO mirv_runtime;

CREATE OR REPLACE FUNCTION mirv_inv.prevent_custodian_disable() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 IF NEW.disabled AND NOT OLD.disabled AND (EXISTS(SELECT 1 FROM mirv_inv.assets WHERE custodian_id=OLD.id) OR EXISTS(SELECT 1 FROM mirv_inv.stock_items WHERE custodian_id=OLD.id))
 THEN RAISE EXCEPTION 'custodian required' USING ERRCODE='M0020'; END IF;
 RETURN NEW;
 END
$$;

CREATE OR REPLACE FUNCTION mirv_kb.purge_snapshot(p_org uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 WITH c AS (SELECT id FROM mirv_kb.collections WHERE org_id=p_org),
 d AS (SELECT x.id,x.revision FROM mirv_kb.documents x JOIN c ON x.collection_id=c.id),
 a AS (SELECT x.id FROM mirv_kb.attachments x JOIN d ON x.document_id=d.id),
 records AS (SELECT r.id,r.kind,r.version FROM mirv_dir.records r JOIN mirv_dir.books b ON b.id=r.book_id WHERE b.org_id=p_org),
 assets AS (SELECT id,version FROM mirv_inv.assets WHERE org_id=p_org),
 stock AS (SELECT id,version FROM mirv_inv.stock_items WHERE org_id=p_org)
 SELECT jsonb_build_object('collections',(SELECT count(*) FROM c),'documents',(SELECT count(*) FROM d),
 'attachments',(SELECT count(*) FROM a),
 'staff',(SELECT count(*) FROM records WHERE kind='staff'),
 'departments',(SELECT count(*) FROM records WHERE kind='department'),
 'locations',(SELECT count(*) FROM records WHERE kind='location'),
 'assets',(SELECT count(*) FROM assets),
 'stock_items',(SELECT count(*) FROM stock),'stock_lots',(SELECT count(*) FROM mirv_inv.stock_lots l JOIN stock s ON s.id=l.item_id),
 'snapshot',encode(sha256(convert_to(
 coalesce((SELECT string_agg(id::text,',' ORDER BY id) FROM c),'')||'|'||
 coalesce((SELECT string_agg(id::text||':'||revision::text,',' ORDER BY id) FROM d),'')||'|'||
 coalesce((SELECT string_agg(id::text,',' ORDER BY id) FROM a),'')||
 coalesce((SELECT '|'||string_agg(id::text||':'||version::text,',' ORDER BY id) FROM records),'')||coalesce((SELECT '|inventory|'||string_agg(id::text||':'||version::text,',' ORDER BY id) FROM assets),'')||coalesce((SELECT '|stock|'||string_agg(id::text||':'||version::text,',' ORDER BY id) FROM stock),''),'UTF8')),'hex'))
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
 -- Fail closed as modules are added. Never implicitly cascade or detach
 -- business records; each new module must implement the lifecycle contract.
 IF EXISTS(SELECT 1 FROM pg_constraint c
 WHERE c.contype='f' AND c.confrelid='mirv.organizations'::regclass
 AND NOT(c.conrelid='mirv.memberships'::regclass AND c.conname='memberships_org_id_fkey')
 AND NOT(c.conrelid='mirv_kb.collections'::regclass AND c.conname='collections_org_id_fkey')
 AND NOT(c.conrelid='mirv_auth.integration_tokens'::regclass AND c.conname='integration_tokens_org_id_fkey')
 AND NOT(c.conrelid='mirv_dir.books'::regclass AND c.conname='books_org_id_fkey')
 AND NOT(c.conrelid='mirv_vault.keys'::regclass AND c.conname='keys_org_id_fkey')
 AND NOT(c.conrelid='mirv_inv.assets'::regclass AND c.conname='assets_org_id_fkey')
 AND NOT(c.conrelid='mirv_inv.stock_items'::regclass AND c.conname='stock_items_org_id_fkey'))
 THEN RAISE EXCEPTION 'unhandled dependencies' USING ERRCODE='M0003'; END IF;
 IF EXISTS(SELECT 1 FROM mirv_vault.keys WHERE org_id=p_id) THEN RAISE EXCEPTION 'unhandled dependencies' USING ERRCODE='M0003'; END IF;
 IF (EXISTS(SELECT 1 FROM mirv_kb.collections WHERE org_id=p_id) OR EXISTS(SELECT 1 FROM mirv_dir.records r JOIN mirv_dir.books b ON b.id=r.book_id WHERE b.org_id=p_id) OR EXISTS(SELECT 1 FROM mirv_inv.assets WHERE org_id=p_id) OR EXISTS(SELECT 1 FROM mirv_inv.stock_items WHERE org_id=p_id)) AND p_snapshot IS DISTINCT FROM (mirv_kb.purge_snapshot(p_id)->>'snapshot')
 THEN RAISE EXCEPTION 'impact changed' USING ERRCODE='M0012'; END IF;
 IF p_mode='detach' THEN
  -- Transfer former organization history only to the initiating custodian;
  -- older snapshots already belonging to another custodian stay private.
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
 -- Keep the request key as a tombstone; remove the organization name.
 UPDATE mirv_auth.org_requests SET name='' WHERE org_id=p_id;
 DELETE FROM mirv_auth.integration_tokens WHERE org_id=p_id;
 DELETE FROM mirv.memberships WHERE org_id=p_id;
 DELETE FROM mirv.organizations WHERE id=p_id;
 END
$$;
