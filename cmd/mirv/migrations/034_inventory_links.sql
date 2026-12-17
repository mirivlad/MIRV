-- Only link records cascade, never the objects being linked.
CREATE TABLE mirv_inv.links (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 asset_id uuid NOT NULL REFERENCES mirv_inv.assets(id) ON DELETE CASCADE,
 target_asset_id uuid REFERENCES mirv_inv.assets(id) ON DELETE CASCADE,
 document_id uuid REFERENCES mirv_kb.documents(id) ON DELETE CASCADE,
 secret_id uuid REFERENCES mirv_vault.records(id) ON DELETE CASCADE,
 created_by uuid NOT NULL REFERENCES mirv.users(id),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK(num_nonnulls(target_asset_id,document_id,secret_id)=1),
 CHECK(target_asset_id IS NULL OR target_asset_id<>asset_id),
 UNIQUE NULLS NOT DISTINCT(asset_id,target_asset_id,document_id,secret_id)
);
CREATE INDEX inv_links_target_asset ON mirv_inv.links(target_asset_id);
CREATE INDEX inv_links_document ON mirv_inv.links(document_id);
CREATE INDEX inv_links_secret ON mirv_inv.links(secret_id);
ALTER TABLE mirv_inv.history DROP CONSTRAINT history_action_check;
ALTER TABLE mirv_inv.history ADD CONSTRAINT history_action_check CHECK(action IN ('create','update','archive','restore','detach','assign','component_move','component_added','component_removed','dispose','component_disposed','transfer_out','transfer_in','link_added','link_removed'));
REVOKE ALL ON mirv_inv.links FROM PUBLIC,mirv_runtime;

-- Metadata only, with live independent target authorization. No Vault envelope
-- or value, no title/id of inaccessible target, no detached target.
CREATE FUNCTION mirv_inv.link_catalog(p_actor uuid,p_asset uuid)
 RETURNS TABLE(target_id uuid,kind text,name text,org_id uuid,collection_id uuid,version bigint,acl_version bigint,permissions integer,updated_at timestamptz)
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT t.id,'asset',t.name,t.org_id,NULL::uuid,t.version::bigint,NULL::bigint,NULL::integer,t.updated_at
 FROM mirv_inv.assets a JOIN mirv_inv.assets t ON t.org_id=a.org_id AND t.id<>a.id
 WHERE a.id=p_asset AND t.archived_at IS NULL AND t.disposition='retained'
 AND ((a.kind='software' AND t.kind IN ('server','pc','network','peripheral','vm')) OR (t.kind='software' AND a.kind IN ('server','pc','network','peripheral','vm')))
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
REVOKE ALL ON FUNCTION mirv_inv.link_catalog(uuid,uuid) FROM PUBLIC,mirv_runtime;
CREATE FUNCTION mirv_inv.read_links(p_token bytea,p_asset uuid,p_kind text,p_q text,p_offset integer,p_candidates boolean) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_inv.assets%ROWTYPE;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT * INTO a FROM mirv_inv.assets WHERE id=p_asset;
 IF NOT FOUND OR mirv_inv.role_for(actor,a.org_id,a.custodian_id) IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF p_candidates IS NULL OR p_kind IS NULL OR p_kind NOT IN ('','asset','vault','runbook') OR p_q IS NULL OR length(p_q)>255 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_candidates AND coalesce(mirv_dir.org_role(actor,a.org_id),'') NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.kind,x.name,x.target_id),'[]') FROM (
 SELECT c.*,l.id AS link_id FROM mirv_inv.link_catalog(actor,a.id) c LEFT JOIN mirv_inv.links l ON
 (l.asset_id=a.id AND (l.target_asset_id=c.target_id AND c.kind='asset' OR l.document_id=c.target_id AND c.kind='runbook' OR l.secret_id=c.target_id AND c.kind='vault'))
 OR (l.target_asset_id=a.id AND l.asset_id=c.target_id AND c.kind='asset')
 WHERE (p_candidates AND l.id IS NULL OR NOT p_candidates AND l.id IS NOT NULL)
 AND (p_kind='' OR c.kind=p_kind) AND (p_q='' OR strpos(lower(c.name),lower(p_q))>0)
 ORDER BY c.kind,c.name,c.target_id LIMIT 100 OFFSET p_offset
 ) x);
 END
$$;
CREATE FUNCTION mirv_inv.write_link(p_token bytea,p_source uuid,p_version integer,p_target uuid,p_target_version bigint,p_kind text,p_action text,p_key text) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_inv.assets%ROWTYPE; t record; host uuid; software uuid; l uuid; fp bytea; prior mirv_inv.requests%ROWTYPE; result jsonb;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 SELECT * INTO a FROM mirv_inv.assets WHERE id=p_source FOR UPDATE;
 IF actor IS NULL OR NOT FOUND OR coalesce(mirv_dir.org_role(actor,a.org_id),'') NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_action IS NULL OR p_action NOT IN ('add','remove') OR p_kind IS NULL OR p_kind NOT IN ('asset','runbook','vault') OR p_target IS NULL OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' OR p_version IS NULL OR p_version NOT BETWEEN 1 AND 2147483646 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO t FROM mirv_inv.link_catalog(actor,p_source) c WHERE c.target_id=p_target AND c.kind=p_kind;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('link',p_source,p_version,p_target,p_target_version,p_kind,p_action)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_inv.requests r WHERE r.actor_id=actor AND r.request_key=p_key;
 IF FOUND THEN IF prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF; RETURN prior.result; END IF;
 IF a.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF a.archived_at IS NOT NULL OR a.disposition<>'retained' THEN RAISE EXCEPTION 'invalid state' USING ERRCODE='M0014'; END IF;
 IF p_kind='asset' THEN
  IF t.version IS DISTINCT FROM p_target_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
  IF a.kind='software' THEN host:=p_target;software:=p_source; ELSE host:=p_source;software:=p_target; END IF;
 ELSE host:=p_source;IF p_target_version IS NOT NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023';END IF;
 END IF;
 IF p_action='add' THEN
  INSERT INTO mirv_inv.links(asset_id,target_asset_id,document_id,secret_id,created_by) VALUES(host,software,CASE WHEN p_kind='runbook' THEN p_target END,CASE WHEN p_kind='vault' THEN p_target END,actor) RETURNING id INTO l;
 ELSE
  DELETE FROM mirv_inv.links x WHERE x.asset_id=host AND (p_kind='asset' AND x.target_asset_id=software OR p_kind='runbook' AND x.document_id=p_target OR p_kind='vault' AND x.secret_id=p_target) RETURNING id INTO l;
  IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 END IF;
 -- No target title, ID or secret metadata in a generally visible asset history.
 UPDATE mirv_inv.assets SET version=version+1,updated_at=clock_timestamp() WHERE id=p_source OR (p_kind='asset' AND id=p_target);
 PERFORM mirv_inv.record_lifecycle(p_source,actor,CASE WHEN p_action='add' THEN 'link_added' ELSE 'link_removed' END,'{}');
 IF p_kind='asset' THEN PERFORM mirv_inv.record_lifecycle(p_target,actor,CASE WHEN p_action='add' THEN 'link_added' ELSE 'link_removed' END,'{}'); END IF;
 SELECT jsonb_build_object('id',id,'version',version) INTO result FROM mirv_inv.assets WHERE id=p_source;
 INSERT INTO mirv_inv.requests VALUES(actor,p_key,fp,p_source,result);
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_inv.read_links(bytea,uuid,text,text,integer,boolean),mirv_inv.write_link(bytea,uuid,integer,uuid,bigint,text,text,text) FROM PUBLIC,mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_inv.read_links(bytea,uuid,text,text,integer,boolean),mirv_inv.write_link(bytea,uuid,integer,uuid,bigint,text,text,text) TO mirv_runtime;

-- MCP intentionally excludes Vault links entirely. A Runbook in a standalone
-- collection additionally requires the credential's outside scope.
CREATE FUNCTION mirv_inv.integration_links(p_hash bytea,p_action text,p_args jsonb) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; tid uuid; temporary bytea; result jsonb; org uuid; src uuid; target uuid; t record; need_write boolean; k text; off_value integer;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT user_id INTO actor FROM mirv_auth.integration_principal(p_hash);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT i.id INTO tid FROM mirv_auth.integration_tokens i WHERE token_hash=p_hash;
 IF p_action IS NULL OR p_action NOT IN ('inventory.links','inventory.link_write') OR p_args IS NULL OR jsonb_typeof(p_args)<>'object' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 org:=nullif(p_args->>'org_id','')::uuid;src:=nullif(p_args->>'id','')::uuid;need_write:=p_action='inventory.link_write';off_value:=coalesce((p_args->>'offset')::integer,0);
 IF org IS NULL OR NOT mirv_auth.scope_allows(p_hash,org,need_write) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF NOT EXISTS(SELECT 1 FROM mirv_inv.assets a WHERE a.id=src AND a.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF off_value NOT BETWEEN 0 AND 100000 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF need_write THEN
  k:=p_args->>'kind';target:=nullif(p_args->>'target_id','')::uuid;
  IF k IS NULL OR k NOT IN ('asset','runbook') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  SELECT * INTO t FROM mirv_inv.link_catalog(actor,src) c WHERE c.target_id=target AND c.kind=k;
  IF NOT FOUND OR NOT mirv_auth.scope_allows(p_hash,t.org_id,false) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
  temporary:=sha256(convert_to(gen_random_uuid()::text||gen_random_uuid()::text,'UTF8'));
  INSERT INTO mirv_auth.sessions(token_hash,user_id,expires_at) VALUES(temporary,actor,clock_timestamp()+interval '1 minute');
  result:=mirv_inv.write_link(temporary,src,(p_args->>'version')::integer,target,(p_args->>'target_version')::bigint,k,p_args->>'action',p_args->>'request_key');
  DELETE FROM mirv_auth.sessions WHERE token_hash=temporary;
 ELSE
  SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.kind,x.name,x.target_id),'[]') INTO result FROM (
  SELECT c.target_id,c.kind,c.name,c.org_id,c.collection_id,c.version,l.id AS link_id
  FROM mirv_inv.link_catalog(actor,src) c JOIN mirv_inv.links l ON
   (l.asset_id=src AND (l.target_asset_id=c.target_id AND c.kind='asset' OR l.document_id=c.target_id AND c.kind='runbook'))
   OR (l.target_asset_id=src AND l.asset_id=c.target_id AND c.kind='asset')
  WHERE c.kind IN ('asset','runbook') AND mirv_auth.scope_allows(p_hash,c.org_id,false)
  ORDER BY c.kind,c.name,c.target_id LIMIT 100 OFFSET off_value
  ) x;
 END IF;
 UPDATE mirv_auth.integration_tokens SET last_used_at=clock_timestamp() WHERE token_hash=p_hash;
 INSERT INTO mirv_auth.integration_audit(token_id,user_id,org_id,action) VALUES(tid,actor,org,'mcp.'||p_action);
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_inv.integration_links(bytea,text,jsonb) FROM PUBLIC,mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_inv.integration_links(bytea,text,jsonb) TO mirv_runtime;
