-- References are opaque, organization-bound paths in canonical Markdown.
-- Check the current document and both ACLs within the reveal transaction.
CREATE FUNCTION mirv_vault.check_runbook_ref(p_token bytea,p_org uuid,p_id uuid,p_doc uuid)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE a uuid;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 a:=mirv_vault.actor(p_token,p_org,p_id,2);
 IF NOT EXISTS(SELECT 1 FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id
 WHERE d.id=p_doc AND c.org_id=p_org AND d.archived_at IS NULL AND c.archived_at IS NULL
 AND mirv_kb.document_role(a,d.id) IS NOT NULL
 AND strpos(d.body,'(/vault/ref/'||p_org::text||'/'||p_id::text||')')>0)
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 END
$$;
REVOKE ALL ON FUNCTION mirv_vault.check_runbook_ref(bytea,uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_vault.check_runbook_ref(bytea,uuid,uuid,uuid) TO mirv_runtime;
