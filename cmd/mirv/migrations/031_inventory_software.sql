-- Optional software entitlement metadata travels with the asset and its versioned snapshots.
ALTER TABLE mirv_inv.assets ADD COLUMN software_version text NOT NULL DEFAULT '' CHECK(length(software_version)<=128),
 ADD COLUMN license_type text NOT NULL DEFAULT '' CHECK(length(license_type)<=128),
 ADD COLUMN license_seats integer CHECK(license_seats BETWEEN 1 AND 1000000),
 ADD COLUMN license_until date CHECK(license_until BETWEEN '0001-01-01' AND '9999-12-31'),
 ADD CONSTRAINT inventory_software_fields CHECK(kind='software' OR (software_version='' AND license_type='' AND license_seats IS NULL AND license_until IS NULL));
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
 ('name','kind','inventory_number','serial_number','allocation','condition','accounting','obsolescence','supplier','purchased_on','warranty_until','notes','department_id','location_id','user_id','responsible_id','software_version','license_type','license_seats','license_until')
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
 coalesce(x.allocation,'service') AS allocation,coalesce(x.condition,'unknown') AS condition,coalesce(x.accounting,'unrecorded') AS accounting,coalesce(x.obsolescence,'unknown') AS obsolescence,
 coalesce(x.supplier,'') AS supplier,x.purchased_on,x.warranty_until,coalesce(x.notes,'') AS notes,x.department_id,x.location_id,x.user_id,x.responsible_id,
 CASE WHEN p_fields ? 'software_version' THEN coalesce(x.software_version,'') ELSE coalesce(a.software_version,'') END AS software_version,
 CASE WHEN p_fields ? 'license_type' THEN coalesce(x.license_type,'') ELSE coalesce(a.license_type,'') END AS license_type,
 CASE WHEN p_fields ? 'license_seats' THEN x.license_seats ELSE a.license_seats END AS license_seats,
 CASE WHEN p_fields ? 'license_until' THEN x.license_until ELSE a.license_until END AS license_until INTO f
 FROM jsonb_to_record(p_fields) AS x(name text,kind text,inventory_number text,serial_number text,allocation text,condition text,accounting text,obsolescence text,supplier text,purchased_on date,warranty_until date,notes text,department_id uuid,location_id uuid,user_id uuid,responsible_id uuid,software_version text,license_type text,license_seats integer,license_until date);
 IF f.name IS NULL OR length(f.name) NOT BETWEEN 1 AND 255 OR f.kind IS NULL OR f.kind NOT IN ('server','pc','network','peripheral','vm','software','component')
 OR length(f.software_version)>128 OR length(f.license_type)>128 OR (f.license_seats IS NOT NULL AND f.license_seats NOT BETWEEN 1 AND 1000000)
 OR (f.license_until IS NOT NULL AND f.license_until NOT BETWEEN '0001-01-01' AND '9999-12-31')
 OR (f.kind<>'software' AND (f.software_version<>'' OR f.license_type<>'' OR f.license_seats IS NOT NULL OR f.license_until IS NOT NULL))
 OR length(f.inventory_number)>128 OR length(f.serial_number)>128 OR length(f.supplier)>255 OR length(f.notes)>4000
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
 INSERT INTO mirv_inv.assets(org_id,name,kind,inventory_number,serial_number,allocation,condition,accounting,obsolescence,supplier,purchased_on,warranty_until,notes,dir_book_id,department_id,location_id,user_id,responsible_id,software_version,license_type,license_seats,license_until)
 VALUES(p_org,f.name,f.kind,f.inventory_number,f.serial_number,f.allocation,f.condition,f.accounting,f.obsolescence,f.supplier,f.purchased_on,f.warranty_until,f.notes,book,f.department_id,f.location_id,f.user_id,f.responsible_id,f.software_version,f.license_type,f.license_seats,f.license_until) RETURNING id INTO target;
 ELSE
 UPDATE mirv_inv.assets SET name=f.name,kind=f.kind,inventory_number=f.inventory_number,serial_number=f.serial_number,allocation=f.allocation,condition=f.condition,accounting=f.accounting,obsolescence=f.obsolescence,supplier=f.supplier,purchased_on=f.purchased_on,warranty_until=f.warranty_until,notes=f.notes,dir_book_id=book,department_id=f.department_id,location_id=f.location_id,user_id=f.user_id,responsible_id=f.responsible_id,software_version=f.software_version,license_type=f.license_type,license_seats=f.license_seats,license_until=f.license_until,version=version+1,updated_at=clock_timestamp() WHERE id=p_id;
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

CREATE FUNCTION mirv_inv.expiring_software(p_token bytea) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.license_until,x.id),'[]'::jsonb) FROM (
 SELECT a.id,a.org_id,a.name,a.license_until FROM mirv_inv.assets a
 WHERE a.kind='software' AND a.disposition='retained' AND a.archived_at IS NULL
 AND a.license_until<=CURRENT_DATE+30 AND mirv_inv.role_for(actor,a.org_id,a.custodian_id) IS NOT NULL
 ORDER BY a.license_until,a.id LIMIT 100
 ) x);
 END
$$;
REVOKE ALL ON FUNCTION mirv_inv.expiring_software(bytea) FROM PUBLIC,mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_inv.expiring_software(bytea) TO mirv_runtime;
