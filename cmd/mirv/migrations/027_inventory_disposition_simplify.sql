-- Disposition tracks the physical lifecycle, not accounting documents.
-- Preserve existing event snapshots and exact idempotent retries.
CREATE OR REPLACE FUNCTION mirv_inv.lifecycle(p_token bytea,p_org uuid,p_id uuid,p_version integer,p_key text,p_action text,p_fields jsonb) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; role_name text; a mirv_inv.assets%ROWTYPE; source mirv_inv.assets%ROWTYPE; target mirv_inv.assets%ROWTYPE; c mirv_inv.assets%ROWTYPE;
 target_id uuid; source_version integer; target_version integer; v_allocation text; v_disposition text; disposed_on date;
 recipient text; price text; currency text; note text; sanitization text; child_choices jsonb; child_events jsonb:='[]'::jsonb; choice jsonb; decision text;
 event jsonb; fp bytea; prior bytea; prior_asset uuid; result jsonb;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 role_name:=mirv_dir.org_role(actor,p_org);
 IF actor IS NULL OR role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_version IS NULL OR p_version NOT BETWEEN 1 AND 2147483646 OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
 OR p_action IS NULL OR p_action NOT IN ('move','dispose') OR p_fields IS NULL OR jsonb_typeof(p_fields)<>'object'
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('lifecycle',p_org,p_id,p_version,p_action,p_fields)::text,'UTF8'));
 SELECT r.fingerprint,r.result,r.asset_id INTO prior,result,prior_asset FROM mirv_inv.requests r WHERE actor_id=actor AND request_key=p_key;
 IF FOUND THEN
  IF prior<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  IF NOT EXISTS(SELECT 1 FROM mirv_inv.assets WHERE id=prior_asset AND org_id=p_org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
  RETURN result;
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_each(p_fields) e WHERE NOT(
 (e.key='source_version' AND jsonb_typeof(e.value) IN ('null','number')) OR
 (p_action='move' AND ((e.key='target_version' AND jsonb_typeof(e.value) IN ('null','number')) OR (e.key IN ('target_id','allocation') AND jsonb_typeof(e.value) IN ('string','null')))) OR
 (p_action='dispose' AND ((e.key='children' AND jsonb_typeof(e.value)='array') OR (e.key IN ('disposition','date','recipient','price','currency','notes','sanitization') AND jsonb_typeof(e.value) IN ('string','null'))))
 )) THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO a FROM mirv_inv.assets WHERE id=p_id AND org_id=p_org FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF a.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF a.archived_at IS NOT NULL OR a.disposition<>'retained' THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 source_version:=(p_fields->>'source_version')::integer;
 IF a.parent_id IS NOT NULL THEN
  SELECT * INTO source FROM mirv_inv.assets WHERE id=a.parent_id AND org_id=p_org FOR UPDATE;
  IF NOT FOUND OR source.archived_at IS NOT NULL OR source.disposition<>'retained' THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
  IF source.version IS DISTINCT FROM source_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 ELSIF source_version IS NOT NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 event:=jsonb_build_object('from_parent_id',source.id,'from_parent_name',source.name,'from_allocation',a.allocation);
 IF p_action='move' THEN
  IF a.kind<>'component' THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
  target_id:=(p_fields->>'target_id')::uuid; target_version:=(p_fields->>'target_version')::integer; v_allocation:=p_fields->>'allocation';
  IF target_id IS NOT NULL THEN
   IF v_allocation IS NOT NULL OR target_id=a.id OR target_id=a.parent_id THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
   SELECT * INTO target FROM mirv_inv.assets WHERE id=target_id AND org_id=p_org FOR UPDATE;
   IF NOT FOUND OR target.kind NOT IN ('server','pc','network','peripheral') OR target.archived_at IS NOT NULL OR target.disposition<>'retained'
   THEN RAISE EXCEPTION 'invalid parent' USING ERRCODE='M0025'; END IF;
   IF target.version IS DISTINCT FROM target_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
   v_allocation:='service';
  ELSIF target_version IS NOT NULL OR v_allocation IS NULL OR v_allocation NOT IN ('warehouse','reserve','repair') OR (a.parent_id IS NULL AND a.allocation=v_allocation) THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  UPDATE mirv_inv.assets SET parent_id=target_id,allocation=v_allocation,version=version+1,updated_at=clock_timestamp() WHERE id=a.id;
  event:=event||jsonb_build_object('to_parent_id',target.id,'to_parent_name',target.name,'to_allocation',v_allocation);
  IF source.id IS NOT NULL THEN
   UPDATE mirv_inv.assets SET version=version+1,updated_at=clock_timestamp() WHERE id=source.id;
   PERFORM mirv_inv.record_lifecycle(source.id,actor,'component_removed',event||jsonb_build_object('component_id',a.id,'component_name',a.name));
  END IF;
  IF target.id IS NOT NULL THEN
   UPDATE mirv_inv.assets SET version=version+1,updated_at=clock_timestamp() WHERE id=target.id;
   PERFORM mirv_inv.record_lifecycle(target.id,actor,'component_added',event||jsonb_build_object('component_id',a.id,'component_name',a.name));
  END IF;
  PERFORM mirv_inv.record_lifecycle(a.id,actor,'component_move',event);
 ELSE
  v_disposition:=p_fields->>'disposition';
  IF coalesce(p_fields->>'date','') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' THEN RAISE EXCEPTION 'invalid date' USING ERRCODE='22023'; END IF;
  disposed_on:=(p_fields->>'date')::date;
  recipient:=btrim(coalesce(p_fields->>'recipient','')); price:=coalesce(p_fields->>'price',''); currency:=upper(coalesce(p_fields->>'currency',''));
  note:=coalesce(p_fields->>'notes',''); sanitization:=coalesce(p_fields->>'sanitization','not_recorded');
  child_choices:=coalesce(p_fields->'children','[]'::jsonb);
  IF v_disposition IS NULL OR v_disposition NOT IN ('sold','transferred','recycled','lost') OR disposed_on IS NULL OR disposed_on NOT BETWEEN '0001-01-01' AND '9999-12-31'
  OR length(recipient)>255 OR (v_disposition IN ('sold','transferred') AND recipient='') OR (price<>'' AND price !~ '^[0-9]{1,12}(\.[0-9]{1,2})?$')
  OR (price='' AND currency<>'') OR (price<>'' AND (currency !~ '^[A-Z]{3}$' OR v_disposition<>'sold'))
  OR length(note)>4000 OR sanitization NOT IN ('not_recorded','recorded','not_applicable')
  THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  IF EXISTS(SELECT 1 FROM jsonb_array_elements(child_choices) j WHERE jsonb_typeof(j)<>'object') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  IF EXISTS(SELECT 1 FROM jsonb_array_elements(child_choices) j CROSS JOIN LATERAL jsonb_each(j) e WHERE NOT((e.key IN ('id','decision') AND jsonb_typeof(e.value)='string') OR (e.key='version' AND jsonb_typeof(e.value)='number'))) THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  IF (SELECT count(*) FROM mirv_inv.assets WHERE parent_id=a.id)<>jsonb_array_length(child_choices)
  OR (SELECT count(DISTINCT j->>'id') FROM jsonb_array_elements(child_choices) j)<>jsonb_array_length(child_choices)
  THEN RAISE EXCEPTION 'assembly changed or incomplete' USING ERRCODE='M0026'; END IF;
  event:=event||jsonb_build_object('disposition',v_disposition,'date',disposed_on,'recipient',recipient,'price',price,'currency',currency,'notes',note,'sanitization',sanitization);
  FOR choice IN SELECT j FROM jsonb_array_elements(child_choices) j LOOP
   SELECT * INTO c FROM mirv_inv.assets WHERE id=(choice->>'id')::uuid AND parent_id=a.id AND org_id=p_org FOR UPDATE;
   IF NOT FOUND OR c.archived_at IS NOT NULL OR c.disposition<>'retained' THEN RAISE EXCEPTION 'assembly changed' USING ERRCODE='M0026'; END IF;
   IF c.version IS DISTINCT FROM (choice->>'version')::integer THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
   decision:=choice->>'decision';
   child_events:=child_events||jsonb_build_array(jsonb_build_object('id',c.id,'name',c.name,'decision',decision,'version',c.version));
   IF decision IS NULL OR decision NOT IN ('include','warehouse','reserve','repair') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
   UPDATE mirv_inv.assets SET parent_id=NULL,allocation=CASE WHEN decision='include' THEN c.allocation ELSE decision END,
    disposition=CASE WHEN decision='include' THEN v_disposition ELSE c.disposition END,
    disposition_on=CASE WHEN decision='include' THEN disposed_on ELSE c.disposition_on END,
    version=version+1,updated_at=clock_timestamp() WHERE id=c.id;
   PERFORM mirv_inv.record_lifecycle(c.id,actor,CASE WHEN decision='include' THEN 'component_disposed' ELSE 'component_move' END,
    jsonb_build_object('from_parent_id',a.id,'from_parent_name',a.name,'to_allocation',CASE WHEN decision='include' THEN c.allocation ELSE decision END,'decision',decision)
    ||CASE WHEN decision='include' THEN (event-'price'-'currency'-'sanitization'-'from_parent_id'-'from_parent_name'-'from_allocation')||jsonb_build_object('included_in_id',a.id,'included_in_name',a.name) ELSE '{}'::jsonb END);
  END LOOP;
  UPDATE mirv_inv.assets SET parent_id=NULL,disposition=v_disposition,disposition_on=disposed_on,version=version+1,updated_at=clock_timestamp() WHERE id=a.id;
  PERFORM mirv_inv.record_lifecycle(a.id,actor,'dispose',event||jsonb_build_object('children',child_events));
  IF source.id IS NOT NULL THEN
   UPDATE mirv_inv.assets SET version=version+1,updated_at=clock_timestamp() WHERE id=source.id;
   PERFORM mirv_inv.record_lifecycle(source.id,actor,'component_removed',jsonb_build_object('component_id',a.id,'component_name',a.name,'disposition',v_disposition));
  END IF;
 END IF;
 SELECT jsonb_build_object('id',id,'version',version) INTO result FROM mirv_inv.assets WHERE id=a.id;
 INSERT INTO mirv_inv.requests VALUES(actor,p_key,fp,a.id,result);
 RETURN result;
 END
$$;
