-- Direct organization transfers preserve asset UUID and composition, with
-- separate outgoing/incoming history scopes and no implicit directory grants.
ALTER TABLE mirv_inv.history DROP CONSTRAINT history_action_check;
ALTER TABLE mirv_inv.history ADD CONSTRAINT history_action_check CHECK(action IN ('create','update','archive','restore','detach','assign','component_move','component_added','component_removed','dispose','component_disposed','transfer_out','transfer_in'));
CREATE FUNCTION mirv_inv.transfer(p_token bytea,p_org uuid,p_id uuid,p_version integer,p_key text,p_action text,p_fields jsonb) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_inv.assets%ROWTYPE; parent mirv_inv.assets%ROWTYPE; c mirv_inv.assets%ROWTYPE;
 dst uuid; src_name text; dst_name text; note text; child_versions jsonb; choice jsonb; ids uuid[]; x uuid;
 fp bytea; prior bytea; prior_asset uuid; result jsonb; event jsonb;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR coalesce(mirv_dir.org_role(actor,p_org),'') NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_action IS DISTINCT FROM 'transfer' OR p_id IS NULL OR p_version IS NULL OR p_version NOT BETWEEN 1 AND 2147483645 OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' OR p_fields IS NULL OR jsonb_typeof(p_fields)<>'object' THEN RAISE EXCEPTION 'invalid transfer' USING ERRCODE='22023'; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_each(p_fields) e WHERE NOT ((e.key IN ('target_org_id','notes') AND jsonb_typeof(e.value) IN ('string','null')) OR (e.key='source_version' AND jsonb_typeof(e.value) IN ('number','null')) OR (e.key='children' AND jsonb_typeof(e.value)='array'))) THEN RAISE EXCEPTION 'invalid fields' USING ERRCODE='22023'; END IF;
 dst:=(p_fields->>'target_org_id')::uuid; note:=coalesce(p_fields->>'notes','');
 IF dst IS NULL OR dst=p_org OR length(note)>4000 THEN RAISE EXCEPTION 'invalid destination' USING ERRCODE='22023'; END IF;
 IF coalesce(mirv_dir.org_role(actor,dst),'') NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('transfer',p_org,p_id,p_version,p_fields)::text,'UTF8'));
 SELECT r.fingerprint,r.asset_id,r.result INTO prior,prior_asset,result FROM mirv_inv.requests r WHERE actor_id=actor AND request_key=p_key;
 IF FOUND THEN
  IF prior<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  IF NOT EXISTS(SELECT 1 FROM mirv_inv.assets WHERE id=prior_asset AND org_id=dst) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
  RETURN result;
 END IF;
 SELECT * INTO a FROM mirv_inv.assets WHERE id=p_id AND org_id=p_org FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF a.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF a.archived_at IS NOT NULL OR a.disposition<>'retained' THEN RAISE EXCEPTION 'invalid state' USING ERRCODE='M0014'; END IF;
 IF a.parent_id IS NOT NULL THEN
  SELECT * INTO parent FROM mirv_inv.assets WHERE id=a.parent_id AND org_id=p_org FOR UPDATE;
  IF NOT FOUND OR parent.archived_at IS NOT NULL OR parent.disposition<>'retained' THEN RAISE EXCEPTION 'invalid parent' USING ERRCODE='M0025'; END IF;
  IF parent.version IS DISTINCT FROM (p_fields->>'source_version')::integer THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 ELSIF p_fields->>'source_version' IS NOT NULL THEN RAISE EXCEPTION 'invalid source version' USING ERRCODE='22023'; END IF;
 child_versions:=coalesce(p_fields->'children','[]'::jsonb);
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(child_versions) j WHERE jsonb_typeof(j)<>'object') THEN RAISE EXCEPTION 'invalid children' USING ERRCODE='22023'; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(child_versions) j CROSS JOIN LATERAL jsonb_each(j) e WHERE NOT ((e.key='id' AND jsonb_typeof(e.value)='string') OR (e.key='version' AND jsonb_typeof(e.value)='number'))) THEN RAISE EXCEPTION 'invalid children' USING ERRCODE='22023'; END IF;
 IF (SELECT count(*) FROM mirv_inv.assets WHERE parent_id=a.id)<>jsonb_array_length(child_versions) OR (SELECT count(DISTINCT j->>'id') FROM jsonb_array_elements(child_versions) j)<>jsonb_array_length(child_versions) THEN RAISE EXCEPTION 'assembly changed' USING ERRCODE='M0026'; END IF;
 ids:=ARRAY[a.id];
 FOR choice IN SELECT j FROM jsonb_array_elements(child_versions) j LOOP
  SELECT * INTO c FROM mirv_inv.assets WHERE id=(choice->>'id')::uuid AND parent_id=a.id AND org_id=p_org FOR UPDATE;
  IF NOT FOUND OR c.archived_at IS NOT NULL OR c.disposition<>'retained' THEN RAISE EXCEPTION 'assembly changed' USING ERRCODE='M0026'; END IF;
  IF c.version IS DISTINCT FROM (choice->>'version')::integer THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
  ids:=array_append(ids,c.id);
 END LOOP;
 SELECT name INTO src_name FROM mirv.organizations WHERE id=p_org;
 SELECT name INTO dst_name FROM mirv.organizations WHERE id=dst;
 event:=jsonb_build_object('from_org_name',src_name,'to_org_name',dst_name,'notes',note);
 -- First capture the former scope's complete snapshots while all members
 -- are still in it, then update the assembly as one transaction.
 UPDATE mirv_inv.assets SET version=version+1,updated_at=clock_timestamp() WHERE id=ANY(ids);
 FOREACH x IN ARRAY ids LOOP
  PERFORM mirv_inv.record_lifecycle(x,actor,'transfer_out',event);
 END LOOP;
 UPDATE mirv_inv.assets SET org_id=dst,dir_book_id=NULL,department_id=NULL,location_id=NULL,user_id=NULL,responsible_id=NULL,
  parent_id=CASE WHEN id=a.id THEN NULL ELSE parent_id END,
  allocation=CASE WHEN id=a.id AND a.parent_id IS NOT NULL THEN 'warehouse' ELSE allocation END,
  version=version+1,updated_at=clock_timestamp() WHERE id=ANY(ids);
 IF parent.id IS NOT NULL THEN
  UPDATE mirv_inv.assets SET version=version+1,updated_at=clock_timestamp() WHERE id=parent.id;
  PERFORM mirv_inv.record_lifecycle(parent.id,actor,'component_removed',event||jsonb_build_object('component_id',a.id,'component_name',a.name,'from_parent_name',parent.name,'to_allocation','warehouse'));
 END IF;
 FOREACH x IN ARRAY ids LOOP
  PERFORM mirv_inv.record_lifecycle(x,actor,'transfer_in',event);
 END LOOP;
 SELECT jsonb_build_object('id',id,'version',version,'target_org_id',dst) INTO result FROM mirv_inv.assets WHERE id=a.id;
 INSERT INTO mirv_inv.requests VALUES(actor,p_key,fp,a.id,result);
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_inv.transfer(bytea,uuid,uuid,integer,text,text,jsonb) FROM PUBLIC,mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_inv.transfer(bytea,uuid,uuid,integer,text,text,jsonb) TO mirv_runtime;
CREATE OR REPLACE FUNCTION mirv_inv.detail(p_token bytea,p_id uuid,p_history boolean,p_offset integer) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_inv.assets%ROWTYPE; role_name text;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_history IS NULL OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO a FROM mirv_inv.assets WHERE id=p_id;
 role_name:=mirv_inv.role_for(actor,a.org_id,a.custodian_id);
 IF role_name IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF NOT p_history THEN RETURN mirv_inv.asset_json(a.id)||jsonb_build_object('role',role_name); END IF;
 -- A receiving organization does not automatically get source-only personnel
 -- names or prior notes. Custodian retains historical access while authorized
 -- for the current asset; other users see only their authorized historical scopes.
 RETURN (SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.version DESC),'[]'::jsonb) FROM (
 SELECT h.version,h.actor_id,h.action,h.occurred_at,h.snapshot
 FROM mirv_inv.history h WHERE h.asset_id=a.id
 AND ((h.org_id IS NOT NULL AND mirv_dir.org_role(actor,h.org_id) IS NOT NULL) OR h.custodian_id=actor)
 ORDER BY h.version DESC LIMIT 100 OFFSET p_offset
 ) x);
 END
$$;
