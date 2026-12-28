-- Extend the Runbooks MCP adapter across existing lifecycle, attachment,
-- template and scope services. No tables or stored data are changed.
CREATE OR REPLACE FUNCTION mirv_kb.integration_call(p_hash bytea,p_action text,p_args jsonb)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; org uuid; legacy uuid; writable boolean; need_write boolean; tid uuid; temporary bytea; result jsonb;
 target_id uuid; target_col uuid; doc_id uuid; offset_value integer; query_value text; mode text; filter_kind text; item_org uuid; fp text; prior text;
 archived_flag boolean; outside_flag boolean; version_value integer; confirm_flag boolean; op text; dest_text text; dest_id uuid; dest_mode text; dest_org uuid;
 file_name text; file_mime text; file_content bytea;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT p.user_id,p.org_id,p.can_write INTO actor,legacy,writable FROM mirv_auth.integration_principal(p_hash) p;
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT t.id,t.scope_mode INTO tid,mode FROM mirv_auth.integration_tokens t WHERE t.token_hash=p_hash;
 IF p_action IS NULL OR p_action NOT IN ('collections','documents','document','history','revision','templates','attachments','attachment','collection.create','collection.rename','collection.archive','collection.restore','collection.move','document.create','document.update','document.archive','document.restore','document.move','template.write','attachment.upload','attachment.delete','org.list','org.create','org.rename','directory.list','directory.create','directory.update')
 OR p_args IS NULL OR jsonb_typeof(p_args)<>'object' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 need_write:=p_action IN ('collection.create','collection.rename','collection.archive','collection.restore','collection.move','document.create','document.update','document.archive','document.restore','document.move','template.write','attachment.upload','attachment.delete','org.create','org.rename','directory.create','directory.update');
 IF need_write AND NOT writable THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 target_id:=nullif(p_args->>'id','')::uuid; target_col:=nullif(p_args->>'collection_id','')::uuid; doc_id:=nullif(p_args->>'document_id','')::uuid;
 org:=nullif(p_args->>'org_id','')::uuid;
 offset_value:=coalesce((p_args->>'offset')::integer,0);query_value:=coalesce(p_args->>'q','');filter_kind:=p_args->>'kind';
 archived_flag:=coalesce((p_args->>'archived')::boolean,false);outside_flag:=coalesce((p_args->>'outside')::boolean,false);
 version_value:=coalesce((p_args->>'version')::integer,0);confirm_flag:=coalesce((p_args->>'confirmed')::boolean,false);
 op:=p_args->>'action';dest_text:=p_args->>'destination';
 IF offset_value NOT BETWEEN 0 AND 100000 OR length(query_value)>512 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF outside_flag AND org IS NOT NULL AND p_action IN ('collections','documents') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_action IN ('document','history','revision','document.update','document.archive','document.restore','document.move','template.write') THEN
 SELECT c.org_id,c.scope_type INTO org,filter_kind FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE d.id=target_id;
 IF NOT FOUND OR filter_kind='detached' OR NOT mirv_auth.scope_allows(p_hash,org,need_write) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF p_action='document.move' THEN
 dest_id:=nullif(dest_text,'')::uuid;
 IF dest_id IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT c.org_id,c.scope_type INTO dest_org,filter_kind FROM mirv_kb.collections c WHERE c.id=dest_id;
 IF NOT FOUND OR filter_kind='detached' OR NOT mirv_auth.scope_allows(p_hash,dest_org,true) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 END IF;
 ELSIF p_action IN ('collection.rename','collection.archive','collection.restore','collection.move') THEN
 SELECT c.org_id,c.scope_type INTO org,filter_kind FROM mirv_kb.collections c WHERE c.id=target_id;
 IF NOT FOUND OR filter_kind='detached' OR NOT mirv_auth.scope_allows(p_hash,org,true) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF p_action='collection.move' THEN
 IF coalesce(dest_text,'')='' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF dest_text IN ('shared','restricted') THEN
 dest_mode:=dest_text;
 IF NOT mirv_auth.scope_allows(p_hash,NULL,true) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSE
 dest_id:=dest_text::uuid;dest_org:=dest_id;
 IF NOT mirv_auth.scope_allows(p_hash,dest_id,true) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 END IF;
 END IF;
 ELSIF p_action='document.create' OR (p_action='documents' AND target_col IS NOT NULL) THEN
 SELECT c.org_id,c.scope_type INTO org,filter_kind FROM mirv_kb.collections c WHERE c.id=target_col;
 IF NOT FOUND OR filter_kind='detached' OR NOT mirv_auth.scope_allows(p_hash,org,need_write) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='templates' THEN
 IF target_col IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT c.org_id,c.scope_type INTO org,filter_kind FROM mirv_kb.collections c WHERE c.id=target_col;
 IF NOT FOUND OR filter_kind='detached' OR NOT mirv_auth.scope_allows(p_hash,org,false) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='attachments' THEN
 IF doc_id IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT c.org_id,c.scope_type INTO org,filter_kind FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE d.id=doc_id;
 IF NOT FOUND OR filter_kind='detached' OR NOT mirv_auth.scope_allows(p_hash,org,false) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='attachment' THEN
 SELECT c.org_id,c.scope_type INTO org,filter_kind FROM mirv_kb.attachments a JOIN mirv_kb.documents d ON d.id=a.document_id JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE a.id=target_id;
 IF NOT FOUND OR filter_kind='detached' OR NOT mirv_auth.scope_allows(p_hash,org,false) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='attachment.upload' THEN
 IF doc_id IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT c.org_id,c.scope_type INTO org,filter_kind FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE d.id=doc_id;
 IF NOT FOUND OR filter_kind='detached' OR NOT mirv_auth.scope_allows(p_hash,org,true) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='attachment.delete' THEN
 IF doc_id IS NULL OR target_id IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT c.org_id,c.scope_type INTO org,filter_kind FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE d.id=doc_id;
 IF NOT FOUND OR filter_kind='detached' OR NOT mirv_auth.scope_allows(p_hash,org,true) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='collection.create' THEN
 filter_kind:=coalesce(nullif(p_args->>'scope_type',''),'organization');
 IF filter_kind NOT IN ('organization','shared','restricted') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF filter_kind='organization' THEN org:=coalesce(org,legacy);IF org IS NULL THEN RAISE EXCEPTION 'organization required' USING ERRCODE='22023'; END IF;
 ELSIF org IS NOT NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF NOT mirv_auth.scope_allows(p_hash,org,true) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSIF p_action IN ('directory.create','directory.update','org.rename') THEN
 IF org IS NULL AND p_action='org.rename' THEN org:=target_id; END IF;
 IF org IS NULL OR NOT mirv_auth.scope_allows(p_hash,org,true) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSIF p_action='org.create' THEN
 IF mode NOT IN ('all','exclude') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSIF org IS NOT NULL AND NOT mirv_auth.scope_allows(p_hash,org,false) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501';
 END IF;
 temporary:=sha256(convert_to(gen_random_uuid()::text||gen_random_uuid()::text,'UTF8'));
 INSERT INTO mirv_auth.sessions(token_hash,user_id,expires_at) VALUES(temporary,actor,clock_timestamp()+interval '1 minute');
 IF p_action='collections' THEN
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]') INTO result FROM (
 SELECT c.id,c.name,c.org_id,c.scope_type,c.archived_at,c.lifecycle_version,c.restricted,mirv_kb.collection_role(actor,c.id) AS role
 FROM mirv_kb.collections c WHERE c.scope_type<>'detached' AND ((c.archived_at IS NOT NULL)=archived_flag)
 AND (NOT outside_flag OR c.org_id IS NULL)
 AND mirv_auth.scope_allows(p_hash,c.org_id,false)
 AND mirv_kb.collection_role(actor,c.id) IS NOT NULL AND (org IS NULL OR c.org_id=org)
 ORDER BY c.name,c.id LIMIT 100 OFFSET offset_value) x;
 ELSIF p_action='documents' THEN
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]') INTO result FROM (
 SELECT d.id,d.collection_id,d.title,d.is_template,d.revision,d.updated_at,d.archived_at,d.restricted,c.restricted AS collection_restricted,c.archived_at AS collection_archived_at,c.name AS collection_name,c.org_id,c.scope_type
 FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id
 WHERE c.scope_type<>'detached' AND ((d.archived_at IS NOT NULL OR c.archived_at IS NOT NULL)=archived_flag)
 AND (NOT outside_flag OR c.org_id IS NULL)
 AND mirv_auth.scope_allows(p_hash,c.org_id,false) AND mirv_kb.document_role(actor,d.id) IS NOT NULL
 AND (target_col IS NULL OR c.id=target_col) AND (org IS NULL OR c.org_id=org)
 AND (query_value='' OR d.search_vector @@ plainto_tsquery('simple'::regconfig,query_value)) ORDER BY d.updated_at DESC,d.id LIMIT 100 OFFSET offset_value) x;
 ELSIF p_action='templates' THEN
 result:=mirv_kb.read(temporary,'templates',target_col,'',NULL,offset_value);
 ELSIF p_action='attachments' THEN
 result:=mirv_kb.attachment_list(temporary,doc_id);
 ELSIF p_action='attachment' THEN
 SELECT f.filename,f.mime,f.content INTO file_name,file_mime,file_content FROM mirv_kb.attachment_get(temporary,target_id) f;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 result:=jsonb_build_object('id',target_id,'filename',file_name,'mime',file_mime,'size',octet_length(file_content),'content_base64',replace(encode(file_content,'base64'),chr(10),''));
 ELSIF p_action='attachment.upload' THEN
 result:=mirv_kb.attachment_upload(temporary,doc_id,p_args->>'filename',coalesce(nullif(p_args->>'mime',''),'application/octet-stream'),
 decode(coalesce(p_args->>'content_base64',''),'base64'),p_args->>'request_key');
 SELECT c.org_id,c.scope_type INTO item_org,filter_kind FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE d.id=doc_id;
 IF NOT FOUND OR filter_kind='detached' OR NOT mirv_auth.scope_allows(p_hash,item_org,true) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSIF p_action='attachment.delete' THEN
 result:=mirv_kb.attachment_delete(temporary,doc_id,ARRAY[target_id],p_args->>'request_key');
 SELECT c.org_id,c.scope_type INTO item_org,filter_kind FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE d.id=doc_id;
 IF NOT FOUND OR filter_kind='detached' OR NOT mirv_auth.scope_allows(p_hash,item_org,true) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSIF p_action IN ('collection.create','document.create','document.update') THEN
 result:=mirv_kb.write(temporary,CASE WHEN p_action='collection.create' AND filter_kind<>'organization' THEN 'collection.create_'||filter_kind ELSE p_action END,target_id,target_col,CASE WHEN p_action='collection.create' THEN org ELSE NULL END,
 p_args->>'title',coalesce(p_args->>'body',''),coalesce((p_args->>'revision')::integer,0),p_args->>'request_key');
 -- Replay can refer to an object that moved after the original mutation.
 IF p_action='collection.create' THEN SELECT c.org_id,c.scope_type INTO item_org,filter_kind FROM mirv_kb.collections c WHERE c.id=(result->>'id')::uuid;
 ELSE SELECT c.org_id,c.scope_type INTO item_org,filter_kind FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE d.id=(result->>'id')::uuid; END IF;
 IF NOT FOUND OR filter_kind='detached' OR NOT mirv_auth.scope_allows(p_hash,item_org,true) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 org:=item_org;
 ELSIF p_action='template.write' THEN
 IF op IS NULL OR op NOT IN ('mark','unmark','instantiate') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 result:=mirv_kb.template_write(temporary,op,target_id,coalesce(p_args->>'title',''),version_value,p_args->>'request_key');
 SELECT c.org_id,c.scope_type INTO item_org,filter_kind FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE d.id=(result->>'id')::uuid;
 IF NOT FOUND OR filter_kind='detached' OR NOT mirv_auth.scope_allows(p_hash,item_org,true) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 org:=item_org;
 ELSIF p_action IN ('collection.rename','collection.archive','collection.restore','collection.move','document.archive','document.restore','document.move') THEN
 IF p_action='collection.move' AND dest_mode IS NOT NULL THEN
 result:=mirv_kb.change_scope(temporary,target_id,dest_mode,NULL,version_value,confirm_flag,p_args->>'request_key');
 ELSE
 result:=mirv_kb.manage(temporary,p_action,target_id,CASE WHEN p_action IN ('collection.move','document.move') THEN dest_id ELSE NULL END,
 CASE WHEN p_action='collection.rename' THEN p_args->>'name' ELSE '' END,version_value,p_args->>'request_key',confirm_flag);
 END IF;
 ELSIF p_action='org.list' THEN
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]') INTO result FROM (
 SELECT o.id,o.id AS org_id,o.name,m.role,o.created_at FROM mirv.organizations o JOIN mirv.memberships m ON m.org_id=o.id AND m.user_id=actor
 WHERE mirv_auth.scope_allows(p_hash,o.id,false) AND (query_value='' OR strpos(lower(o.name),lower(query_value))>0)
 ORDER BY o.name,o.id LIMIT 100 OFFSET offset_value) x;
 ELSIF p_action='org.create' THEN
 org:=mirv_auth.create_organization(temporary,p_args->>'name',p_args->>'request_key');
 IF NOT mirv_auth.scope_allows(p_hash,org,true) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 result:=jsonb_build_object('id',org,'org_id',org);
 ELSIF p_action='org.rename' THEN
 IF target_id IS DISTINCT FROM org OR p_args->>'request_key' IS NULL OR (p_args->>'request_key') !~ '^[A-Za-z0-9_.:-]{1,128}$' OR p_args->>'expected_name' IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 fp:=encode(sha256(convert_to(jsonb_build_array('org.rename',org,p_args->>'name',p_args->>'expected_name')::text,'UTF8')),'hex');
 SELECT r.fingerprint,r.result INTO prior,result FROM mirv_kb.requests r WHERE actor_id=actor AND request_key=p_args->>'request_key';
 IF FOUND THEN IF prior<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
 IF NOT EXISTS(SELECT 1 FROM mirv.memberships m WHERE m.org_id=org AND m.user_id=actor AND m.role IN ('owner','admin')) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSE
 IF NOT EXISTS(SELECT 1 FROM mirv.organizations o WHERE o.id=org AND o.name=p_args->>'expected_name') THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 PERFORM mirv_auth.change_organization(temporary,org,'rename',p_args->>'name');
 result:=jsonb_build_object('id',org,'org_id',org,'name',btrim(p_args->>'name'));
 INSERT INTO mirv_kb.requests(actor_id,request_key,fingerprint,result) VALUES(actor,p_args->>'request_key',fp,result);
 END IF;
 ELSIF p_action='directory.list' THEN
 IF filter_kind IS NULL OR filter_kind NOT IN ('staff','department','location') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]') INTO result FROM (
 SELECT r.id,b.org_id,r.kind,r.name,r.code,r.parent_id,p.name AS parent_name,r.position,r.contact,r.notes,r.archived_at,r.version,r.updated_at
 FROM mirv_dir.records r JOIN mirv_dir.books b ON b.id=r.book_id LEFT JOIN mirv_dir.records p ON p.book_id=r.book_id AND p.id=r.parent_id
 WHERE b.org_id IS NOT NULL AND mirv_auth.scope_allows(p_hash,b.org_id,false) AND (org IS NULL OR b.org_id=org) AND r.kind=filter_kind AND r.archived_at IS NULL
 AND (query_value='' OR strpos(lower(r.name||' '||r.code||' '||r.position),lower(query_value))>0)
 ORDER BY r.name,r.id LIMIT 100 OFFSET offset_value) x;
 ELSIF p_action IN ('directory.create','directory.update') THEN
 result:=mirv_dir.write(temporary,org,split_part(p_action,'.',2),target_id,filter_kind,p_args->>'name',coalesce(p_args->>'code',''),nullif(p_args->>'parent_id','')::uuid,coalesce(p_args->>'position',''),coalesce(p_args->>'contact',''),coalesce(p_args->>'notes',''),coalesce((p_args->>'version')::integer,0),p_args->>'request_key');
 ELSE
 result:=mirv_kb.read(temporary,p_action,target_id,query_value,org,offset_value);
 END IF;
 DELETE FROM mirv_auth.sessions WHERE token_hash=temporary;
 UPDATE mirv_auth.integration_tokens SET last_used_at=clock_timestamp() WHERE token_hash=p_hash;
 IF jsonb_typeof(result)='array' AND p_action IN ('collections','documents','org.list','directory.list') AND jsonb_array_length(result)>0 THEN
 INSERT INTO mirv_auth.integration_audit(token_id,user_id,org_id,action)
 SELECT DISTINCT tid,actor,(x->>'org_id')::uuid,'mcp.'||p_action FROM jsonb_array_elements(result) x;
 ELSE INSERT INTO mirv_auth.integration_audit(token_id,user_id,org_id,action) VALUES(tid,actor,org,'mcp.'||p_action); END IF;
 IF p_action IN ('collection.move','document.move') AND dest_org IS DISTINCT FROM org THEN
 INSERT INTO mirv_auth.integration_audit(token_id,user_id,org_id,action) VALUES(tid,actor,dest_org,'mcp.'||p_action);
 END IF;
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_kb.integration_call(bytea,text,jsonb) FROM PUBLIC,mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_kb.integration_call(bytea,text,jsonb) TO mirv_runtime;

-- Shared Runbooks attachment deletion service used by REST and MCP.
-- Deletion is physical and never rewrites document text or revision history;
-- references in current or historical Markdown may become broken by decision.
CREATE FUNCTION mirv_kb.attachment_delete(p_token bytea,p_doc uuid,p_ids uuid[],p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; col uuid; org uuid; role_name text; ids uuid[]; del_id uuid; deleted_count integer;
 result jsonb; prior text; fp text;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_doc IS NULL OR p_ids IS NULL OR cardinality(p_ids) NOT BETWEEN 1 AND 100
 OR array_position(p_ids,NULL::uuid) IS NOT NULL OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT array_agg(DISTINCT x ORDER BY x) INTO ids FROM unnest(p_ids) x;
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT d.collection_id,c.org_id INTO col,org FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE d.id=p_doc;
 role_name:=mirv_kb.document_role(actor,p_doc);
 IF EXISTS(SELECT 1 FROM mirv_kb.collections WHERE id=col AND scope_type='detached')
 OR role_name IS NULL OR role_name NOT IN ('owner','admin','editor')
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF EXISTS(SELECT 1 FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE d.id=p_doc AND (d.archived_at IS NOT NULL OR c.archived_at IS NOT NULL))
 THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 fp:=encode(sha256(convert_to(jsonb_build_array('attachment.delete',p_doc,ids)::text,'UTF8')),'hex');
 SELECT r.fingerprint,r.result INTO prior,result FROM mirv_kb.requests r WHERE actor_id=actor AND request_key=p_key;
 IF FOUND THEN
 IF prior<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
 RETURN result;
 END IF;
 IF EXISTS(SELECT 1 FROM unnest(ids) x WHERE NOT EXISTS(SELECT 1 FROM mirv_kb.attachments a WHERE a.id=x AND a.document_id=p_doc))
 THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 DELETE FROM mirv_kb.attachments WHERE document_id=p_doc AND id=ANY(ids);
 GET DIAGNOSTICS deleted_count = ROW_COUNT;
 IF deleted_count<>cardinality(ids) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 FOR del_id IN SELECT unnest(ids) LOOP
 PERFORM mirv_kb.record_event(org,actor,'runbooks.attachment.delete','attachment',del_id);
 END LOOP;
 result:=jsonb_build_object('document_id',p_doc,'deleted',deleted_count,'ids',to_jsonb(ids));
 INSERT INTO mirv_kb.requests(actor_id,request_key,fingerprint,result) VALUES(actor,p_key,fp,result);
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_kb.attachment_delete(bytea,uuid,uuid[],text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_kb.attachment_delete(bytea,uuid,uuid[],text) TO mirv_runtime;
