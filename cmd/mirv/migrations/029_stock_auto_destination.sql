-- Cross-organization transfer resolves or creates a compatible material in the same transaction.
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
 IF EXISTS(SELECT 1 FROM jsonb_each(p_fields) e WHERE jsonb_typeof(e.value) NOT IN ('string','null') OR e.key NOT IN ('name','unit','minimum','notes','quantity','lot_id','location_id','supplier','date','return_event_id','target_item_id','target_version','target_org_id','host_id','host_version','serial_number','disposition','recipient')) THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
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
