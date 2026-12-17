-- Individually identifiable assets. Stock lots and component edges are separate
-- future tables: a row here always represents one durable identity.
CREATE SCHEMA mirv_inv;
REVOKE ALL ON SCHEMA mirv_inv FROM PUBLIC;
GRANT USAGE ON SCHEMA mirv_inv TO mirv_runtime;
ALTER TABLE mirv_dir.books ADD CONSTRAINT dir_books_org_id_unique UNIQUE(org_id,id);
CREATE TABLE mirv_inv.assets (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid REFERENCES mirv.organizations(id),
 custodian_id uuid REFERENCES mirv.users(id),
 name text NOT NULL CHECK(length(btrim(name)) BETWEEN 1 AND 255),
 kind text NOT NULL CHECK(kind IN ('server','pc','network','peripheral','vm','software','component')),
 inventory_number text NOT NULL DEFAULT '' CHECK(length(inventory_number)<=128),
 serial_number text NOT NULL DEFAULT '' CHECK(length(serial_number)<=128),
 allocation text NOT NULL DEFAULT 'service' CHECK(allocation IN ('service','warehouse','reserve','repair')),
 condition text NOT NULL DEFAULT 'unknown' CHECK(condition IN ('unknown','working','faulty','irreparable')),
 accounting text NOT NULL DEFAULT 'unrecorded' CHECK(accounting IN ('unrecorded','booked','written_off')),
 obsolescence text NOT NULL DEFAULT 'unknown' CHECK(obsolescence IN ('unknown','current','obsolete')),
 -- Disposition changes require a dedicated transaction, not ordinary edits.
 disposition text NOT NULL DEFAULT 'retained' CHECK(disposition IN ('retained','sold','transferred','recycled','lost')),
 supplier text NOT NULL DEFAULT '' CHECK(length(supplier)<=255),
 purchased_on date CHECK(purchased_on BETWEEN '0001-01-01' AND '9999-12-31'),
 warranty_until date CHECK(warranty_until BETWEEN '0001-01-01' AND '9999-12-31'),
 notes text NOT NULL DEFAULT '' CHECK(length(notes)<=4000),
 dir_book_id uuid,
 department_id uuid,
 location_id uuid,
 user_id uuid,
 responsible_id uuid,
 archived_at timestamptz,
 version integer NOT NULL DEFAULT 1 CHECK(version>0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK ((org_id IS NULL) <> (custodian_id IS NULL)),
 CHECK ((dir_book_id IS NULL) = (department_id IS NULL AND location_id IS NULL AND user_id IS NULL AND responsible_id IS NULL)),
 CHECK (dir_book_id IS NULL OR org_id IS NOT NULL),
 FOREIGN KEY(org_id,dir_book_id) REFERENCES mirv_dir.books(org_id,id),
 FOREIGN KEY(dir_book_id,department_id) REFERENCES mirv_dir.records(book_id,id),
 FOREIGN KEY(dir_book_id,location_id) REFERENCES mirv_dir.records(book_id,id),
 FOREIGN KEY(dir_book_id,user_id) REFERENCES mirv_dir.records(book_id,id),
 FOREIGN KEY(dir_book_id,responsible_id) REFERENCES mirv_dir.records(book_id,id)
);
CREATE INDEX inv_assets_org_list ON mirv_inv.assets(org_id,archived_at,name,id);
CREATE INDEX inv_assets_custodian_list ON mirv_inv.assets(custodian_id,archived_at,name,id) WHERE org_id IS NULL;
CREATE INDEX inv_assets_dir_book ON mirv_inv.assets(dir_book_id);
CREATE TABLE mirv_inv.history (
 asset_id uuid NOT NULL REFERENCES mirv_inv.assets(id),
 version integer NOT NULL CHECK(version>0),
 -- Historical scope survives org purge and cannot confer current asset access.
 org_id uuid, custodian_id uuid,
 actor_id uuid NOT NULL REFERENCES mirv.users(id),
 action text NOT NULL CHECK(action IN ('create','update','archive','restore','detach','assign')),
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 snapshot jsonb NOT NULL,
 CHECK ((org_id IS NULL) <> (custodian_id IS NULL)),
 PRIMARY KEY(asset_id,version)
);
CREATE TABLE mirv_inv.requests (
 actor_id uuid NOT NULL REFERENCES mirv.users(id),
 request_key text NOT NULL,
 fingerprint bytea NOT NULL,
 asset_id uuid NOT NULL,
 result jsonb NOT NULL,
 PRIMARY KEY(actor_id,request_key)
);
-- Internal projection: no raw directory contact/notes, and no secret values.
CREATE FUNCTION mirv_inv.asset_json(p_id uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT (to_jsonb(a)-'custodian_id'-'dir_book_id') || jsonb_build_object(
 'department_name',d.name,'location_name',l.name,'user_name',u.name,'responsible_name',r.name,
 'department_archived',d.archived_at IS NOT NULL,'location_archived',l.archived_at IS NOT NULL,
 'user_archived',u.archived_at IS NOT NULL,'responsible_archived',r.archived_at IS NOT NULL)
 FROM mirv_inv.assets a
 LEFT JOIN mirv_dir.records d ON d.id=a.department_id
 LEFT JOIN mirv_dir.records l ON l.id=a.location_id
 LEFT JOIN mirv_dir.records u ON u.id=a.user_id
 LEFT JOIN mirv_dir.records r ON r.id=a.responsible_id
 WHERE a.id=p_id
$$;
CREATE FUNCTION mirv_inv.role_for(p_actor uuid,p_org uuid,p_custodian uuid) RETURNS text
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT CASE WHEN p_org IS NULL AND p_actor=p_custodian THEN 'custodian'
             WHEN p_org IS NOT NULL THEN mirv_dir.org_role(p_actor,p_org) END
$$;
CREATE FUNCTION mirv_inv.read(p_token bytea,p_org uuid,p_unassigned boolean,p_archived boolean,p_stock boolean,p_kind text,p_allocation text,p_query text,p_offset integer) RETURNS jsonb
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
 AND (NOT p_stock OR a.allocation IN ('warehouse','reserve'))
 AND (p_kind='' OR a.kind=p_kind) AND (p_allocation='' OR a.allocation=p_allocation)
 AND (p_query='' OR strpos(lower(a.name||' '||a.inventory_number||' '||a.serial_number),lower(p_query))>0)
 ORDER BY a.name,a.id LIMIT 100 OFFSET p_offset
 ) x);
 END
$$;
CREATE FUNCTION mirv_inv.detail(p_token bytea,p_id uuid,p_history boolean,p_offset integer) RETURNS jsonb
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
 -- for the current asset; other users see only their own scope's revisions.
 RETURN (SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.version DESC),'[]'::jsonb) FROM (
 SELECT h.version,h.actor_id,h.action,h.occurred_at,h.snapshot
 FROM mirv_inv.history h WHERE h.asset_id=a.id
 AND ((h.org_id=a.org_id AND a.org_id IS NOT NULL) OR h.custodian_id=actor)
 ORDER BY h.version DESC LIMIT 100 OFFSET p_offset
 ) x);
 END
$$;
CREATE FUNCTION mirv_inv.append_history(p_id uuid,p_actor uuid,p_action text) RETURNS void
 LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $$
 INSERT INTO mirv_inv.history(asset_id,version,org_id,custodian_id,actor_id,action,snapshot)
 SELECT a.id,a.version,a.org_id,a.custodian_id,p_actor,p_action,mirv_inv.asset_json(a.id)
 FROM mirv_inv.assets a WHERE a.id=p_id
$$;

CREATE FUNCTION mirv_inv.write(p_token bytea,p_org uuid,p_id uuid,p_action text,p_version integer,p_key text,p_fields jsonb) RETURNS jsonb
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
 ('name','kind','inventory_number','serial_number','allocation','condition','accounting','obsolescence','supplier','purchased_on','warranty_until','notes','department_id','location_id','user_id','responsible_id')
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
 coalesce(x.supplier,'') AS supplier,x.purchased_on,x.warranty_until,coalesce(x.notes,'') AS notes,x.department_id,x.location_id,x.user_id,x.responsible_id INTO f
 FROM jsonb_to_record(p_fields) AS x(name text,kind text,inventory_number text,serial_number text,allocation text,condition text,accounting text,obsolescence text,supplier text,purchased_on date,warranty_until date,notes text,department_id uuid,location_id uuid,user_id uuid,responsible_id uuid);
 IF f.name IS NULL OR length(f.name) NOT BETWEEN 1 AND 255 OR f.kind IS NULL OR f.kind NOT IN ('server','pc','network','peripheral','vm','software','component')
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
 INSERT INTO mirv_inv.assets(org_id,name,kind,inventory_number,serial_number,allocation,condition,accounting,obsolescence,supplier,purchased_on,warranty_until,notes,dir_book_id,department_id,location_id,user_id,responsible_id)
 VALUES(p_org,f.name,f.kind,f.inventory_number,f.serial_number,f.allocation,f.condition,f.accounting,f.obsolescence,f.supplier,f.purchased_on,f.warranty_until,f.notes,book,f.department_id,f.location_id,f.user_id,f.responsible_id) RETURNING id INTO target;
 ELSE
 UPDATE mirv_inv.assets SET name=f.name,kind=f.kind,inventory_number=f.inventory_number,serial_number=f.serial_number,allocation=f.allocation,condition=f.condition,accounting=f.accounting,obsolescence=f.obsolescence,supplier=f.supplier,purchased_on=f.purchased_on,warranty_until=f.warranty_until,notes=f.notes,dir_book_id=book,department_id=f.department_id,location_id=f.location_id,user_id=f.user_id,responsible_id=f.responsible_id,version=version+1,updated_at=clock_timestamp() WHERE id=p_id;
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
-- Custodian is a real account, never an employee directory record. Mirror
-- the protection for detached Runbooks and directories.
CREATE FUNCTION mirv_inv.prevent_custodian_disable() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 IF NEW.disabled AND NOT OLD.disabled AND EXISTS(SELECT 1 FROM mirv_inv.assets WHERE custodian_id=OLD.id)
 THEN RAISE EXCEPTION 'custodian required' USING ERRCODE='M0020'; END IF;
 RETURN NEW;
 END
$$;
CREATE TRIGGER inventory_custodian_disabling BEFORE UPDATE OF disabled ON mirv.users
 FOR EACH ROW EXECUTE FUNCTION mirv_inv.prevent_custodian_disable();
REVOKE ALL ON ALL TABLES IN SCHEMA mirv_inv FROM PUBLIC,mirv_runtime;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA mirv_inv FROM PUBLIC,mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_inv.read(bytea,uuid,boolean,boolean,boolean,text,text,text,integer),
 mirv_inv.detail(bytea,uuid,boolean,integer),mirv_inv.write(bytea,uuid,uuid,text,integer,text,jsonb) TO mirv_runtime;

-- Register Inventory in organization lifecycle; preserve every existing dependency guard.
CREATE OR REPLACE FUNCTION mirv_kb.purge_snapshot(p_org uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 WITH c AS (SELECT id FROM mirv_kb.collections WHERE org_id=p_org),
 d AS (SELECT x.id,x.revision FROM mirv_kb.documents x JOIN c ON x.collection_id=c.id),
 a AS (SELECT x.id FROM mirv_kb.attachments x JOIN d ON x.document_id=d.id),
 records AS (SELECT r.id,r.kind,r.version FROM mirv_dir.records r JOIN mirv_dir.books b ON b.id=r.book_id WHERE b.org_id=p_org),
 assets AS (SELECT id,version FROM mirv_inv.assets WHERE org_id=p_org)
 SELECT jsonb_build_object('collections',(SELECT count(*) FROM c),'documents',(SELECT count(*) FROM d),
 'attachments',(SELECT count(*) FROM a),
 'staff',(SELECT count(*) FROM records WHERE kind='staff'),
 'departments',(SELECT count(*) FROM records WHERE kind='department'),
 'locations',(SELECT count(*) FROM records WHERE kind='location'),
 'assets',(SELECT count(*) FROM assets),
 'snapshot',encode(sha256(convert_to(
 coalesce((SELECT string_agg(id::text,',' ORDER BY id) FROM c),'')||'|'||
 coalesce((SELECT string_agg(id::text||':'||revision::text,',' ORDER BY id) FROM d),'')||'|'||
 coalesce((SELECT string_agg(id::text,',' ORDER BY id) FROM a),'')||
 coalesce((SELECT '|'||string_agg(id::text||':'||version::text,',' ORDER BY id) FROM records),'')||coalesce((SELECT '|inventory|'||string_agg(id::text||':'||version::text,',' ORDER BY id) FROM assets),''),'UTF8')),'hex'))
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
 AND NOT(c.conrelid='mirv_inv.assets'::regclass AND c.conname='assets_org_id_fkey'))
 THEN RAISE EXCEPTION 'unhandled dependencies' USING ERRCODE='M0003'; END IF;
 IF EXISTS(SELECT 1 FROM mirv_vault.keys WHERE org_id=p_id) THEN RAISE EXCEPTION 'unhandled dependencies' USING ERRCODE='M0003'; END IF;
 IF (EXISTS(SELECT 1 FROM mirv_kb.collections WHERE org_id=p_id) OR EXISTS(SELECT 1 FROM mirv_dir.records r JOIN mirv_dir.books b ON b.id=r.book_id WHERE b.org_id=p_id) OR EXISTS(SELECT 1 FROM mirv_inv.assets WHERE org_id=p_id)) AND p_snapshot IS DISTINCT FROM (mirv_kb.purge_snapshot(p_id)->>'snapshot')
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
  UPDATE mirv_dir.books SET org_id=NULL,custodian_id=actor WHERE org_id=p_id;
  UPDATE mirv_kb.documents d SET acl_users='{}',acl_version=d.acl_version+1 FROM mirv_kb.collections c WHERE d.collection_id=c.id AND c.org_id=p_id;
  UPDATE mirv_kb.collections SET org_id=NULL,custodian_id=actor,acl_users='{}',acl_version=acl_version+1 WHERE org_id=p_id;
 ELSE
  DELETE FROM mirv_inv.history h USING mirv_inv.assets a WHERE h.asset_id=a.id AND a.org_id=p_id;
  DELETE FROM mirv_inv.assets WHERE org_id=p_id;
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
