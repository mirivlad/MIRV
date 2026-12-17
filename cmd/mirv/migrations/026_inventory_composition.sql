-- Individually identifiable components. One level of physical composition;
-- components cannot themselves contain components. Lot accounting is separate.
ALTER TABLE mirv_inv.assets ADD COLUMN parent_id uuid REFERENCES mirv_inv.assets(id) DEFERRABLE INITIALLY DEFERRED;
ALTER TABLE mirv_inv.assets ADD COLUMN disposition_on date CHECK(disposition_on BETWEEN '0001-01-01' AND '9999-12-31');
ALTER TABLE mirv_inv.assets ADD CONSTRAINT inventory_placement_check CHECK (parent_id IS NULL OR (parent_id<>id AND kind='component' AND disposition='retained' AND allocation='service'));
ALTER TABLE mirv_inv.assets ADD CONSTRAINT inventory_disposition_date_check CHECK ((disposition='retained')=(disposition_on IS NULL));
CREATE INDEX inv_assets_parent ON mirv_inv.assets(parent_id) WHERE parent_id IS NOT NULL;
ALTER TABLE mirv_inv.history DROP CONSTRAINT history_action_check;
ALTER TABLE mirv_inv.history ADD CONSTRAINT history_action_check CHECK(action IN ('create','update','archive','restore','detach','assign','component_move','component_added','component_removed','dispose','component_disposed'));
-- Deferred because an organization purge/detach or an assembly assignment
-- legitimately changes all members in one transaction.
CREATE FUNCTION mirv_inv.check_composition() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE a mirv_inv.assets%ROWTYPE; p mirv_inv.assets%ROWTYPE;
 BEGIN
 SELECT * INTO a FROM mirv_inv.assets WHERE id=NEW.id;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF a.parent_id IS NOT NULL THEN
  SELECT * INTO p FROM mirv_inv.assets WHERE id=a.parent_id;
  IF NOT FOUND OR p.kind NOT IN ('server','pc','network','peripheral') OR p.disposition<>'retained'
   OR p.org_id IS DISTINCT FROM a.org_id OR p.custodian_id IS DISTINCT FROM a.custodian_id
  THEN RAISE EXCEPTION 'invalid assembly' USING ERRCODE='M0025'; END IF;
 END IF;
 IF EXISTS(SELECT 1 FROM mirv_inv.assets c WHERE c.parent_id=a.id AND
  (a.kind NOT IN ('server','pc','network','peripheral') OR a.disposition<>'retained'
   OR c.org_id IS DISTINCT FROM a.org_id OR c.custodian_id IS DISTINCT FROM a.custodian_id))
 THEN RAISE EXCEPTION 'invalid assembly' USING ERRCODE='M0025'; END IF;
 RETURN NULL;
 END
$$;
CREATE CONSTRAINT TRIGGER inventory_composition_integrity AFTER INSERT OR UPDATE ON mirv_inv.assets
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION mirv_inv.check_composition();
CREATE OR REPLACE FUNCTION mirv_inv.asset_json(p_id uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT (to_jsonb(a)-'custodian_id'-'dir_book_id') || jsonb_build_object(
 'department_name',d.name,'location_name',l.name,'user_name',u.name,'responsible_name',r.name,
 'department_archived',d.archived_at IS NOT NULL,'location_archived',l.archived_at IS NOT NULL,'user_archived',u.archived_at IS NOT NULL,'responsible_archived',r.archived_at IS NOT NULL,
 'parent_name',p.name,'parent_version',p.version,'parent_archived',p.archived_at IS NOT NULL,
 'component_count',(SELECT count(*) FROM mirv_inv.assets c WHERE c.parent_id=a.id))
 FROM mirv_inv.assets a
 LEFT JOIN mirv_dir.records d ON d.id=a.department_id
 LEFT JOIN mirv_dir.records l ON l.id=a.location_id
 LEFT JOIN mirv_dir.records u ON u.id=a.user_id
 LEFT JOIN mirv_dir.records r ON r.id=a.responsible_id
 LEFT JOIN mirv_inv.assets p ON p.id=a.parent_id
 WHERE a.id=p_id
$$;
CREATE OR REPLACE FUNCTION mirv_inv.read(p_token bytea,p_org uuid,p_unassigned boolean,p_archived boolean,p_stock boolean,p_kind text,p_allocation text,p_query text,p_offset integer) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR (p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_unassigned IS NULL OR p_archived IS NULL OR p_stock IS NULL OR (p_unassigned AND p_org IS NOT NULL)
 OR p_kind IS NULL OR p_kind NOT IN ('','server','pc','network','peripheral','vm','software','component')
 OR p_allocation IS NULL OR p_allocation NOT IN ('','service','warehouse','reserve','repair')
 OR p_query IS NULL OR length(p_query)>255 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(mirv_inv.asset_json(x.id)||jsonb_build_object('role',x.role) ORDER BY x.name,x.id),'[]'::jsonb) FROM (
 SELECT a.id,a.name,mirv_inv.role_for(actor,a.org_id,a.custodian_id) AS role
 FROM mirv_inv.assets a
 WHERE (a.archived_at IS NOT NULL)=p_archived
 AND ((p_unassigned AND a.org_id IS NULL AND a.custodian_id=actor)
 OR (NOT p_unassigned AND a.org_id IS NOT NULL AND (p_org IS NULL OR a.org_id=p_org) AND mirv_dir.org_role(actor,a.org_id) IS NOT NULL))
 AND (NOT p_stock OR (a.parent_id IS NULL AND a.disposition='retained' AND a.allocation IN ('warehouse','reserve')))
 AND (p_kind='' OR a.kind=p_kind) AND (p_allocation='' OR a.allocation=p_allocation)
 AND (p_query='' OR strpos(lower(a.name||' '||a.inventory_number||' '||a.serial_number),lower(p_query))>0)
 ORDER BY a.name,a.id LIMIT 100 OFFSET p_offset
 ) x);
 END
$$;
-- The caller sees only same-scope cards. Candidates are available physical
-- hosts in the current organization, never another organization.
CREATE FUNCTION mirv_inv.related(p_token bytea,p_id uuid,p_targets boolean,p_query text,p_offset integer) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_inv.assets%ROWTYPE;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_targets IS NULL OR p_query IS NULL OR length(p_query)>255 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO a FROM mirv_inv.assets WHERE id=p_id;
 IF NOT FOUND OR mirv_inv.role_for(actor,a.org_id,a.custodian_id) IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(mirv_inv.asset_json(x.id) ORDER BY x.name,x.id),'[]'::jsonb) FROM (
 SELECT c.id,c.name FROM mirv_inv.assets c
 WHERE (NOT p_targets AND c.parent_id=a.id)
 OR (p_targets AND a.org_id IS NOT NULL AND a.kind='component' AND c.org_id=a.org_id AND c.kind IN ('server','pc','network','peripheral')
 AND c.archived_at IS NULL AND c.disposition='retained' AND c.id IS DISTINCT FROM a.parent_id
 AND (p_query='' OR strpos(lower(c.name||' '||c.inventory_number||' '||c.serial_number),lower(p_query))>0))
 ORDER BY c.name,c.id LIMIT 100 OFFSET p_offset
 ) x);
 END
$$;
-- Existing CRUD retains its request keys and API, but cannot bypass a
-- composition transition. Assignment of a detached host carries its full
-- assembly; selecting a detached child alone is forbidden.
ALTER FUNCTION mirv_inv.write(bytea,uuid,uuid,text,integer,text,jsonb) RENAME TO write_base;
REVOKE ALL ON FUNCTION mirv_inv.write_base(bytea,uuid,uuid,text,integer,text,jsonb) FROM PUBLIC,mirv_runtime;
CREATE FUNCTION mirv_inv.write(p_token bytea,p_org uuid,p_id uuid,p_action text,p_version integer,p_key text,p_fields jsonb) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_inv.assets%ROWTYPE; result jsonb; child uuid;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF EXISTS(SELECT 1 FROM mirv_inv.requests r WHERE r.actor_id=actor AND r.request_key=p_key) THEN
  RETURN mirv_inv.write_base(p_token,p_org,p_id,p_action,p_version,p_key,p_fields);
 END IF;
 SELECT * INTO a FROM mirv_inv.assets WHERE id=p_id AND
 ((p_action='assign' AND org_id IS NULL AND custodian_id=actor AND mirv_dir.org_role(actor,p_org) IN ('owner','admin'))
 OR (p_action<>'assign' AND org_id=p_org AND mirv_dir.org_role(actor,p_org) IN ('owner','admin','editor')));
 IF FOUND AND a.version=p_version THEN
  IF p_action='assign' AND a.parent_id IS NOT NULL THEN RAISE EXCEPTION 'assign parent assembly' USING ERRCODE='M0026'; END IF;
  IF p_action='update' AND ((a.parent_id IS NOT NULL AND (p_fields->>'kind' IS DISTINCT FROM 'component' OR coalesce(p_fields->>'allocation','service')<>'service'))
   OR (a.disposition<>'retained' AND coalesce(p_fields->>'allocation','service')<>a.allocation)
   OR (p_fields->>'kind' NOT IN ('server','pc','network','peripheral') AND EXISTS(SELECT 1 FROM mirv_inv.assets WHERE parent_id=a.id)))
  THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 END IF;
 result:=mirv_inv.write_base(p_token,p_org,p_id,p_action,p_version,p_key,p_fields);
 IF p_action='assign' THEN
  FOR child IN UPDATE mirv_inv.assets SET org_id=p_org,custodian_id=NULL,version=version+1,updated_at=clock_timestamp()
   WHERE parent_id=p_id AND org_id IS NULL AND custodian_id=actor RETURNING id LOOP
   PERFORM mirv_inv.append_history(child,actor,'assign');
   INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id) VALUES(p_org,actor,'inventory.assign','asset',child);
  END LOOP;
 END IF;
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_inv.record_lifecycle(p_id uuid,p_actor uuid,p_action text,p_event jsonb) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE o uuid;
 BEGIN
 PERFORM mirv_inv.append_history(p_id,p_actor,p_action);
 UPDATE mirv_inv.history h SET snapshot=h.snapshot||jsonb_build_object('event',p_event)
 FROM mirv_inv.assets a WHERE h.asset_id=a.id AND h.version=a.version AND a.id=p_id;
 SELECT org_id INTO o FROM mirv_inv.assets WHERE id=p_id;
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id) VALUES(o,p_actor,'inventory.'||p_action,'asset',p_id);
 END
$$;
CREATE FUNCTION mirv_inv.lifecycle(p_token bytea,p_org uuid,p_id uuid,p_version integer,p_key text,p_action text,p_fields jsonb) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; role_name text; a mirv_inv.assets%ROWTYPE; source mirv_inv.assets%ROWTYPE; target mirv_inv.assets%ROWTYPE; c mirv_inv.assets%ROWTYPE;
 target_id uuid; source_version integer; target_version integer; v_allocation text; v_disposition text; disposed_on date;
 recipient text; price text; currency text; evidence text; note text; sanitization text; child_choices jsonb; child_events jsonb:='[]'::jsonb; choice jsonb; decision text;
 event jsonb; fp bytea; prior bytea; prior_asset uuid; result jsonb;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 role_name:=mirv_dir.org_role(actor,p_org);
 IF actor IS NULL OR role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_version IS NULL OR p_version NOT BETWEEN 1 AND 2147483646 OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
 OR p_action IS NULL OR p_action NOT IN ('move','dispose') OR p_fields IS NULL OR jsonb_typeof(p_fields)<>'object'
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_each(p_fields) e WHERE NOT(
 (e.key='source_version' AND jsonb_typeof(e.value) IN ('null','number')) OR
 (p_action='move' AND ((e.key='target_version' AND jsonb_typeof(e.value) IN ('null','number')) OR (e.key IN ('target_id','allocation') AND jsonb_typeof(e.value) IN ('string','null')))) OR
 (p_action='dispose' AND ((e.key='children' AND jsonb_typeof(e.value)='array') OR (e.key IN ('disposition','date','recipient','price','currency','document','notes','sanitization') AND jsonb_typeof(e.value) IN ('string','null'))))
 )) THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('lifecycle',p_org,p_id,p_version,p_action,p_fields)::text,'UTF8'));
 SELECT r.fingerprint,r.result,r.asset_id INTO prior,result,prior_asset FROM mirv_inv.requests r WHERE actor_id=actor AND request_key=p_key;
 IF FOUND THEN
  IF prior<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  IF NOT EXISTS(SELECT 1 FROM mirv_inv.assets WHERE id=prior_asset AND org_id=p_org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
  RETURN result;
 END IF;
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
  evidence:=btrim(coalesce(p_fields->>'document','')); note:=coalesce(p_fields->>'notes',''); sanitization:=coalesce(p_fields->>'sanitization','not_recorded');
  child_choices:=coalesce(p_fields->'children','[]'::jsonb);
  IF v_disposition IS NULL OR v_disposition NOT IN ('sold','transferred','recycled','lost') OR disposed_on IS NULL OR disposed_on NOT BETWEEN '0001-01-01' AND '9999-12-31'
  OR length(recipient)>255 OR (v_disposition IN ('sold','transferred') AND recipient='') OR (price<>'' AND price !~ '^[0-9]{1,12}(\.[0-9]{1,2})?$')
  OR (price='' AND currency<>'') OR (price<>'' AND (currency !~ '^[A-Z]{3}$' OR v_disposition<>'sold'))
  OR length(evidence)>1000 OR length(note)>4000 OR sanitization NOT IN ('not_recorded','recorded','not_applicable')
  THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  IF EXISTS(SELECT 1 FROM jsonb_array_elements(child_choices) j WHERE jsonb_typeof(j)<>'object') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  IF EXISTS(SELECT 1 FROM jsonb_array_elements(child_choices) j CROSS JOIN LATERAL jsonb_each(j) e WHERE NOT((e.key IN ('id','decision') AND jsonb_typeof(e.value)='string') OR (e.key='version' AND jsonb_typeof(e.value)='number'))) THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  IF (SELECT count(*) FROM mirv_inv.assets WHERE parent_id=a.id)<>jsonb_array_length(child_choices)
  OR (SELECT count(DISTINCT j->>'id') FROM jsonb_array_elements(child_choices) j)<>jsonb_array_length(child_choices)
  THEN RAISE EXCEPTION 'assembly changed or incomplete' USING ERRCODE='M0026'; END IF;
  event:=event||jsonb_build_object('disposition',v_disposition,'date',disposed_on,'recipient',recipient,'price',price,'currency',currency,'document',evidence,'notes',note,'sanitization',sanitization);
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
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA mirv_inv FROM PUBLIC,mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_inv.read(bytea,uuid,boolean,boolean,boolean,text,text,text,integer),
 mirv_inv.detail(bytea,uuid,boolean,integer),mirv_inv.write(bytea,uuid,uuid,text,integer,text,jsonb),
 mirv_inv.related(bytea,uuid,boolean,text,integer),mirv_inv.lifecycle(bytea,uuid,uuid,integer,text,text,jsonb) TO mirv_runtime;
