-- Complete Inventory MCP parity using the existing Inventory service layer.
-- Adds explicit-organization component target candidates, expiring software,
-- link candidate search and pre-pagination link filters. Private detached
-- custody remains outside the organization-scoped MCP contract.

CREATE OR REPLACE FUNCTION mirv_inv.expiring_software(p_token bytea,p_org uuid,p_offset integer) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR (p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.license_until,x.id),'[]'::jsonb) FROM (
 SELECT a.id,a.org_id,a.name,a.license_until FROM mirv_inv.assets a
 WHERE a.kind='software' AND a.disposition='retained' AND a.archived_at IS NULL
 AND a.license_until<=CURRENT_DATE+30
 AND (p_org IS NULL OR a.org_id=p_org)
 AND mirv_inv.role_for(actor,a.org_id,a.custodian_id) IS NOT NULL
 ORDER BY a.license_until,a.id LIMIT 100 OFFSET p_offset
 ) x);
 END
$$;
REVOKE ALL ON FUNCTION mirv_inv.expiring_software(bytea,uuid,integer) FROM PUBLIC,mirv_runtime;
CREATE OR REPLACE FUNCTION mirv_inv.expiring_software(p_token bytea) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 RETURN mirv_inv.expiring_software(p_token,NULL::uuid,0);
 END
$$;
REVOKE ALL ON FUNCTION mirv_inv.expiring_software(bytea) FROM PUBLIC,mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_inv.expiring_software(bytea) TO mirv_runtime;

CREATE OR REPLACE FUNCTION mirv_inv.integration_call(p_hash bytea,p_action text,p_args jsonb) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; tid uuid; temporary bytea; result jsonb; org uuid; obj_id uuid; target_org uuid; target_item uuid; actual_org uuid; need_write boolean; fields jsonb; version_value integer; offset_value integer; op text; view_name text;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT user_id INTO actor FROM mirv_auth.integration_principal(p_hash);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT t.id INTO tid FROM mirv_auth.integration_tokens t WHERE t.token_hash=p_hash;
 IF p_action IS NULL OR p_action NOT IN ('inventory.assets','inventory.asset','inventory.history','inventory.components','inventory.targets','inventory.expiring','inventory.stock','inventory.stock_detail','inventory.write','inventory.lifecycle','inventory.stock_write') OR p_args IS NULL OR jsonb_typeof(p_args)<>'object' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 org:=nullif(p_args->>'org_id','')::uuid;obj_id:=nullif(p_args->>'id','')::uuid;
 need_write:=p_action IN ('inventory.write','inventory.lifecycle','inventory.stock_write');
 IF org IS NULL OR NOT mirv_auth.scope_allows(p_hash,org,need_write) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 fields:=coalesce(p_args->'fields','{}'::jsonb);op:=p_args->>'action';offset_value:=coalesce((p_args->>'offset')::integer,0);version_value:=coalesce((p_args->>'version')::integer,0);
 IF offset_value NOT BETWEEN 0 AND 100000 OR length(coalesce(p_args->>'q',''))>255 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_action IN ('inventory.asset','inventory.history','inventory.components','inventory.targets') OR (p_action IN ('inventory.write','inventory.lifecycle') AND obj_id IS NOT NULL AND op<>'transfer') THEN
  IF NOT EXISTS(SELECT 1 FROM mirv_inv.assets a WHERE a.id=obj_id AND a.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='inventory.stock_detail' OR (p_action='inventory.stock_write' AND obj_id IS NOT NULL) THEN
  IF NOT EXISTS(SELECT 1 FROM mirv_inv.stock_items i WHERE i.id=obj_id AND i.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 END IF;
 IF p_action='inventory.write' AND op NOT IN ('create','update','archive','restore') OR p_action='inventory.lifecycle' AND op NOT IN ('move','dispose','transfer') OR p_action='inventory.stock_write' AND op NOT IN ('create','update','receive','consume','return','move','adjust','extract','dispose','archive','restore') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_action='inventory.lifecycle' AND op='transfer' THEN
  target_org:=nullif(fields->>'target_org_id','')::uuid;
  IF target_org IS NULL OR NOT mirv_auth.scope_allows(p_hash,target_org,true) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  -- Allow exact transfer replay after the object moved; transfer() validates
  -- the original source scope, version and request fingerprint itself.
 ELSIF p_action='inventory.stock_write' AND op='move' THEN
  target_org:=nullif(fields->>'target_org_id','')::uuid;
  target_item:=nullif(fields->>'target_item_id','')::uuid;
  IF target_item IS NOT NULL THEN
   SELECT i.org_id INTO actual_org FROM mirv_inv.stock_items i WHERE i.id=target_item;
   IF actual_org IS NULL OR NOT mirv_auth.scope_allows(p_hash,actual_org,true) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
  END IF;
  IF target_org IS NOT NULL AND NOT mirv_auth.scope_allows(p_hash,target_org,true) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 END IF;
 temporary:=sha256(convert_to(gen_random_uuid()::text||gen_random_uuid()::text,'UTF8'));
 INSERT INTO mirv_auth.sessions(token_hash,user_id,expires_at) VALUES(temporary,actor,clock_timestamp()+interval '1 minute');
 IF p_action='inventory.assets' THEN
  result:=mirv_inv.read(temporary,org,false,coalesce((p_args->>'archived')::boolean,false),coalesce((p_args->>'stock')::boolean,false),coalesce(p_args->>'kind',''),coalesce(p_args->>'allocation',''),coalesce(p_args->>'q',''),offset_value);
 ELSIF p_action='inventory.asset' THEN result:=mirv_inv.detail(temporary,obj_id,false,0);
 ELSIF p_action='inventory.history' THEN
  -- Historical authorization is narrower than the session user's full ACL.
  SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.version DESC),'[]'::jsonb) INTO result FROM (
   SELECT h.version,h.actor_type,h.actor_id,h.action,h.occurred_at,h.snapshot FROM mirv_inv.history h WHERE h.asset_id=obj_id AND h.org_id IS NOT NULL AND mirv_auth.scope_allows(p_hash,h.org_id,false) ORDER BY h.version DESC LIMIT 100 OFFSET offset_value
  ) x;
 ELSIF p_action='inventory.components' THEN result:=mirv_inv.related(temporary,obj_id,false,'',offset_value);
 ELSIF p_action='inventory.targets' THEN result:=mirv_inv.related(temporary,obj_id,true,coalesce(p_args->>'q',''),offset_value);
 ELSIF p_action='inventory.expiring' THEN result:=mirv_inv.expiring_software(temporary,org,offset_value);
 ELSIF p_action='inventory.stock' THEN result:=mirv_inv.stock_read(temporary,org,false,coalesce((p_args->>'archived')::boolean,false),coalesce(p_args->>'q',''),offset_value,coalesce((p_args->>'low')::boolean,false));
 ELSIF p_action='inventory.stock_detail' THEN
  view_name:=coalesce(p_args->>'view','detail');
  IF view_name='history' THEN
   SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.version DESC),'[]'::jsonb) INTO result FROM (
    SELECT e.id,e.version,e.actor_id,e.action,e.occurred_at,e.data FROM mirv_inv.stock_events e WHERE e.item_id=obj_id AND e.org_id=org ORDER BY e.version DESC LIMIT 100 OFFSET offset_value
   ) x;
  ELSE result:=mirv_inv.stock_detail(temporary,obj_id,view_name,offset_value);END IF;
 ELSIF p_action='inventory.write' THEN result:=mirv_inv.write(temporary,org,obj_id,op,version_value,p_args->>'request_key',fields);
 ELSIF p_action='inventory.lifecycle' THEN
  IF op='transfer' THEN result:=mirv_inv.transfer(temporary,org,obj_id,version_value,p_args->>'request_key',op,fields);
  ELSE result:=mirv_inv.lifecycle(temporary,org,obj_id,version_value,p_args->>'request_key',op,fields);END IF;
 ELSE result:=mirv_inv.stock_write(temporary,org,obj_id,version_value,p_args->>'request_key',op,fields);
 END IF;
 DELETE FROM mirv_auth.sessions WHERE token_hash=temporary;
 UPDATE mirv_auth.integration_tokens SET last_used_at=clock_timestamp() WHERE token_hash=p_hash;
 INSERT INTO mirv_auth.integration_audit(token_id,user_id,org_id,action) VALUES(tid,actor,org,'mcp.'||p_action);
 IF coalesce(target_org,actual_org) IS NOT NULL AND coalesce(target_org,actual_org)<>org THEN
  INSERT INTO mirv_auth.integration_audit(token_id,user_id,org_id,action) VALUES(tid,actor,coalesce(target_org,actual_org),'mcp.'||p_action);
 END IF;
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_inv.integration_call(bytea,text,jsonb) FROM PUBLIC,mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_inv.integration_call(bytea,text,jsonb) TO mirv_runtime;

-- MCP intentionally excludes Vault links entirely. A Runbook in a standalone
-- collection additionally requires the credential's outside scope.
CREATE OR REPLACE FUNCTION mirv_inv.integration_links(p_hash bytea,p_action text,p_args jsonb) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; tid uuid; temporary bytea; result jsonb; org uuid; src uuid; target uuid; t record; need_write boolean; k text; off_value integer; q_value text;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT user_id INTO actor FROM mirv_auth.integration_principal(p_hash);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT i.id INTO tid FROM mirv_auth.integration_tokens i WHERE token_hash=p_hash;
 IF p_action IS NULL OR p_action NOT IN ('inventory.links','inventory.link_write','inventory.link_targets') OR p_args IS NULL OR jsonb_typeof(p_args)<>'object' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 org:=nullif(p_args->>'org_id','')::uuid;src:=nullif(p_args->>'id','')::uuid;need_write:=p_action='inventory.link_write';off_value:=coalesce((p_args->>'offset')::integer,0);
 k:=coalesce(p_args->>'kind','');q_value:=coalesce(p_args->>'q','');
 IF org IS NULL OR NOT mirv_auth.scope_allows(p_hash,org,need_write) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF NOT EXISTS(SELECT 1 FROM mirv_inv.assets a WHERE a.id=src AND a.org_id=org) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF off_value NOT BETWEEN 0 AND 100000 OR length(q_value)>255 OR k NOT IN ('','asset','runbook') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF need_write THEN
  target:=nullif(p_args->>'target_id','')::uuid;
  IF k NOT IN ('asset','runbook') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  SELECT * INTO t FROM mirv_inv.link_catalog(actor,src) c WHERE c.target_id=target AND c.kind=k;
  IF NOT FOUND OR NOT mirv_auth.scope_allows(p_hash,t.org_id,false) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
  temporary:=sha256(convert_to(gen_random_uuid()::text||gen_random_uuid()::text,'UTF8'));
  INSERT INTO mirv_auth.sessions(token_hash,user_id,expires_at) VALUES(temporary,actor,clock_timestamp()+interval '1 minute');
  result:=mirv_inv.write_link(temporary,src,(p_args->>'version')::integer,target,(p_args->>'target_version')::bigint,k,p_args->>'action',p_args->>'request_key');
  DELETE FROM mirv_auth.sessions WHERE token_hash=temporary;
 ELSIF p_action='inventory.link_targets' THEN
  IF coalesce(mirv_dir.org_role(actor,org),'') NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.kind,x.name,x.target_id),'[]') INTO result FROM (
   SELECT c.target_id,c.kind,c.name,c.org_id,c.collection_id,c.version
   FROM mirv_inv.link_catalog(actor,src) c
   WHERE c.kind IN ('asset','runbook') AND mirv_auth.scope_allows(p_hash,c.org_id,false)
   AND (k='' OR c.kind=k) AND (q_value='' OR strpos(lower(c.name),lower(q_value))>0)
   AND NOT EXISTS(SELECT 1 FROM mirv_inv.links l WHERE
    (l.asset_id=src AND ((l.target_asset_id=c.target_id AND c.kind='asset') OR (l.document_id=c.target_id AND c.kind='runbook')))
    OR (c.kind='asset' AND l.target_asset_id=src AND l.asset_id=c.target_id))
   ORDER BY c.kind,c.name,c.target_id LIMIT 100 OFFSET off_value
  ) x;
 ELSE
  SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.kind,x.name,x.target_id),'[]') INTO result FROM (
   SELECT c.target_id,c.kind,c.name,c.org_id,c.collection_id,c.version,l.id AS link_id
   FROM mirv_inv.link_catalog(actor,src) c JOIN mirv_inv.links l ON
    (l.asset_id=src AND (l.target_asset_id=c.target_id AND c.kind='asset' OR l.document_id=c.target_id AND c.kind='runbook'))
    OR (l.target_asset_id=src AND l.asset_id=c.target_id AND c.kind='asset')
   WHERE c.kind IN ('asset','runbook') AND mirv_auth.scope_allows(p_hash,c.org_id,false)
    AND (k='' OR c.kind=k) AND (q_value='' OR strpos(lower(c.name),lower(q_value))>0)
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
