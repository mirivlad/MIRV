-- Scope transitions must be explicit, revision-checked, and fail closed
-- before transferring any document history containing incompatible Vault links.
ALTER TABLE mirv_kb.outside_events ADD COLUMN source_scope text,
 ADD COLUMN destination_scope text, ADD COLUMN source_org_id uuid, ADD COLUMN destination_org_id uuid;
CREATE FUNCTION mirv_kb.has_foreign_vault_ref(p_col uuid,p_doc uuid,p_org uuid) RETURNS boolean
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT EXISTS(
 SELECT 1 FROM (
  SELECT d.body FROM mirv_kb.documents d WHERE d.collection_id=p_col AND (p_doc IS NULL OR d.id=p_doc)
  UNION ALL
  SELECT r.body FROM mirv_kb.revisions r JOIN mirv_kb.documents d ON d.id=r.document_id WHERE d.collection_id=p_col AND (p_doc IS NULL OR d.id=p_doc)
 ) x WHERE strpos(CASE WHEN p_org IS NULL THEN lower(x.body) ELSE replace(lower(x.body),'/vault/ref/'||p_org::text||'/','') END,'/vault/ref/')>0)
$$;
REVOKE ALL ON FUNCTION mirv_kb.has_foreign_vault_ref(uuid,uuid,uuid) FROM PUBLIC,mirv_runtime;
CREATE FUNCTION mirv_kb.change_scope(p_token bytea,p_id uuid,p_mode text,p_org uuid,p_version integer,p_confirm boolean,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; admin boolean; c mirv_kb.collections%ROWTYPE; fp text; prior text; result jsonb;
 BEGIN
 IF p_id IS NULL OR p_mode IS NULL OR p_mode NOT IN ('organization','shared','restricted') OR ((p_mode='organization') IS DISTINCT FROM (p_org IS NOT NULL))
 OR p_confirm IS DISTINCT FROM true OR p_version IS NULL OR p_version<1 OR p_version>=2147483647 OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id,instance_admin INTO actor,admin FROM mirv_auth.session_user(p_token);
 SELECT * INTO c FROM mirv_kb.collections WHERE id=p_id FOR UPDATE;
 IF coalesce(mirv_kb.collection_role(actor,p_id),'') NOT IN ('owner','admin') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NOT NULL AND NOT EXISTS(SELECT 1 FROM mirv.memberships m JOIN mirv.organizations o ON o.id=m.org_id
 WHERE m.user_id=actor AND m.org_id=p_org AND o.archived_at IS NULL AND m.role IN ('owner','admin'))
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_org IS NULL AND c.org_id IS NOT NULL AND NOT admin THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 fp:=encode(sha256(convert_to(jsonb_build_array('scope',p_id,p_mode,p_org,p_version)::text,'UTF8')),'hex');
 SELECT r.fingerprint,r.result INTO prior,result FROM mirv_kb.requests r WHERE actor_id=actor AND request_key=p_key;
 IF FOUND THEN
 IF prior<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
 RETURN result;
 END IF;
 IF c.lifecycle_version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF c.archived_at IS NOT NULL AND c.scope_type<>'detached' OR (c.scope_type=p_mode AND c.org_id IS NOT DISTINCT FROM p_org)
 THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 IF mirv_kb.has_foreign_vault_ref(p_id,NULL,p_org) THEN RAISE EXCEPTION 'incompatible Vault reference in document history' USING ERRCODE='M0027'; END IF;
 UPDATE mirv_kb.collections SET org_id=p_org,custodian_id=CASE WHEN p_org IS NULL THEN actor ELSE NULL END,
 standalone_mode=CASE WHEN p_org IS NULL THEN p_mode ELSE NULL END,restricted=CASE WHEN p_mode='organization' THEN c.restricted ELSE p_mode='restricted' END,
 acl_users='{}',outside_editors='{}',acl_version=acl_version+1,lifecycle_version=lifecycle_version+1 WHERE id=p_id;
 UPDATE mirv_kb.documents SET acl_users='{}',acl_version=acl_version+1 WHERE collection_id=p_id;
 IF c.org_id IS NOT NULL THEN PERFORM mirv_kb.record_event(c.org_id,actor,'runbooks.collection.scope.'||c.scope_type||'.'||p_mode,'collection',p_id); END IF;
 IF p_org IS NOT NULL AND p_org IS DISTINCT FROM c.org_id THEN PERFORM mirv_kb.record_event(p_org,actor,'runbooks.collection.receive','collection',p_id); END IF;
 IF c.org_id IS NULL OR p_org IS NULL THEN
 INSERT INTO mirv_kb.outside_events(actor_id,action,object_type,object_id,source_scope,destination_scope,source_org_id,destination_org_id)
 VALUES(actor,'runbooks.collection.scope','collection',p_id,c.scope_type,p_mode,c.org_id,p_org); END IF;
 result:=jsonb_build_object('id',p_id,'collection_id',p_id,'lifecycle_version',p_version+1,'scope_type',p_mode,'org_id',p_org);
 INSERT INTO mirv_kb.requests(actor_id,request_key,fingerprint,result) VALUES(actor,p_key,fp,result);
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_kb.change_scope(bytea,uuid,text,uuid,integer,boolean,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_kb.change_scope(bytea,uuid,text,uuid,integer,boolean,text) TO mirv_runtime;
-- Keep internal implementations private, and remove old bypasses.
ALTER FUNCTION mirv_kb.write(bytea,text,uuid,uuid,uuid,text,text,integer,text) RENAME TO write_internal;
REVOKE ALL ON FUNCTION mirv_kb.write_internal(bytea,text,uuid,uuid,uuid,text,text,integer,text) FROM PUBLIC,mirv_runtime;
CREATE FUNCTION mirv_kb.write(p_token bytea,p_action text,p_id uuid,p_collection uuid,p_org uuid,p_title text,p_body text,p_revision integer,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 IF p_action='collection.assign' THEN RAISE EXCEPTION 'explicit scope change required' USING ERRCODE='22023'; END IF;
 RETURN mirv_kb.write_internal(p_token,p_action,p_id,p_collection,p_org,p_title,p_body,p_revision,p_key);
 END
$$;
REVOKE ALL ON FUNCTION mirv_kb.write(bytea,text,uuid,uuid,uuid,text,text,integer,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_kb.write(bytea,text,uuid,uuid,uuid,text,text,integer,text) TO mirv_runtime;
ALTER FUNCTION mirv_kb.manage(bytea,text,uuid,uuid,text,integer,text) RENAME TO manage_internal;
REVOKE ALL ON FUNCTION mirv_kb.manage_internal(bytea,text,uuid,uuid,text,integer,text) FROM PUBLIC,mirv_runtime;
CREATE FUNCTION mirv_kb.manage(p_token bytea,p_action text,p_id uuid,p_destination uuid,p_name text,p_version integer,p_key text,p_confirm boolean)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; src uuid; src_org uuid; dst_org uuid;
 BEGIN
 IF p_action='collection.move' THEN RETURN mirv_kb.change_scope(p_token,p_id,'organization',p_destination,p_version,p_confirm,p_key); END IF;
 IF p_action='document.move' THEN
 IF p_confirm IS DISTINCT FROM true THEN RAISE EXCEPTION 'confirmation required' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 SELECT c.id,c.org_id INTO src,src_org FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE d.id=p_id;
 SELECT c.org_id INTO dst_org FROM mirv_kb.collections c WHERE c.id=p_destination;
 IF coalesce(mirv_kb.document_role(actor,p_id),'') NOT IN ('owner','admin','editor') OR coalesce(mirv_kb.collection_role(actor,p_destination),'') NOT IN ('owner','admin','editor')
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF src_org IS DISTINCT FROM dst_org AND mirv_kb.has_foreign_vault_ref(src,p_id,dst_org) THEN RAISE EXCEPTION 'incompatible Vault reference in document history' USING ERRCODE='M0027'; END IF;
 END IF;
 RETURN mirv_kb.manage_internal(p_token,p_action,p_id,p_destination,p_name,p_version,p_key);
 END
$$;
REVOKE ALL ON FUNCTION mirv_kb.manage(bytea,text,uuid,uuid,text,integer,text,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_kb.manage(bytea,text,uuid,uuid,text,integer,text,boolean) TO mirv_runtime;
