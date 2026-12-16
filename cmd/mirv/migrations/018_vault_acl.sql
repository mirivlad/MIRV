-- Grant administration is itself an explicit per-record privilege.
CREATE FUNCTION mirv_vault.acl(p_token bytea,p_org uuid,p_id uuid,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE a uuid; result jsonb;
 BEGIN
 IF p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000 THEN
  RAISE EXCEPTION 'invalid offset' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420111);
 a:=mirv_vault.actor(p_token,p_org,p_id,8);
 SELECT jsonb_build_object('version',r.acl_version,'actor',a,'members',
  coalesce((SELECT jsonb_agg(to_jsonb(x) ORDER BY x.username,x.id) FROM (
   SELECT u.id,u.username,u.display_name,u.disabled,coalesce(g.permissions,0) AS permissions
   FROM mirv.memberships m JOIN mirv.users u ON u.id=m.user_id
   LEFT JOIN mirv_vault.grants g ON g.org_id=m.org_id AND g.user_id=m.user_id AND g.record_id=p_id
   WHERE m.org_id=p_org ORDER BY u.username,u.id LIMIT 100 OFFSET p_offset
  ) x),'[]'::jsonb)) INTO result
 FROM mirv_vault.records r WHERE r.org_id=p_org AND r.id=p_id;
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_vault.acl(bytea,uuid,uuid,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_vault.acl(bytea,uuid,uuid,integer) TO mirv_runtime;
