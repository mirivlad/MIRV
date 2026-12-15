-- Metadata-only catalog. A single statement rechecks active membership and
-- per-record visibility. Neither field names nor ciphertext are returned.
CREATE FUNCTION mirv_vault.catalog(p_token bytea,p_org uuid,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE a uuid; result jsonb;
 BEGIN
 IF p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000 THEN
  RAISE EXCEPTION 'invalid offset' USING ERRCODE='22023'; END IF;
 SELECT s.id INTO a FROM mirv_auth.session_user(p_token) s
 JOIN mirv.memberships m ON m.user_id=s.id AND m.org_id=p_org
 JOIN mirv.organizations o ON o.id=m.org_id AND o.archived_at IS NULL;
 IF a IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.label,x.id),'[]'::jsonb) INTO result FROM (
  SELECT r.id,r.label,r.revision,r.acl_version,g.permissions,r.updated_at
  FROM mirv_auth.session_user(p_token) s
  JOIN mirv.memberships m ON m.user_id=s.id AND m.org_id=p_org
  JOIN mirv.organizations o ON o.id=m.org_id AND o.archived_at IS NULL
  JOIN mirv_vault.grants g ON g.org_id=m.org_id AND g.user_id=m.user_id
  JOIN mirv_vault.records r ON r.org_id=g.org_id AND r.id=g.record_id
  WHERE s.id=a AND (g.permissions & 1)=1 AND r.archived_at IS NULL
  ORDER BY r.label,r.id LIMIT 100 OFFSET p_offset
 ) x;
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_vault.catalog(bytea,uuid,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_vault.catalog(bytea,uuid,integer) TO mirv_runtime;
