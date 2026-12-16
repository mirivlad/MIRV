-- Only non-secret root metadata and an authenticated encrypted check value
-- persist in PostgreSQL. The root bytes remain off DB.
CREATE TABLE mirv_vault.root_binding (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 root_id uuid NOT NULL,
 check_envelope bytea NOT NULL CHECK(octet_length(check_envelope) BETWEEN 42 AND 128),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE mirv_vault.root_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 actor_id uuid REFERENCES mirv.users(id),
 action text NOT NULL,
 old_root_id uuid,new_root_id uuid NOT NULL,
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON mirv_vault.root_binding,mirv_vault.root_events FROM PUBLIC,mirv_runtime;
CREATE FUNCTION mirv_vault.root_probe() RETURNS TABLE(root_id text,check_envelope bytea,has_keys boolean)
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT coalesce((SELECT b.root_id::text FROM mirv_vault.root_binding b),''),(SELECT b.check_envelope FROM mirv_vault.root_binding b),
 EXISTS(SELECT 1 FROM mirv_vault.keys) OR EXISTS(SELECT 1 FROM mirv_vault.records)
$$;
CREATE FUNCTION mirv_vault.root_legacy_keys() RETURNS TABLE(org_id text,generation integer,root_id text,envelope bytea)
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT k.org_id::text,k.generation,k.root_key_id::text,k.envelope FROM mirv_vault.keys k WHERE NOT EXISTS(SELECT 1 FROM mirv_vault.root_binding)
$$;
CREATE FUNCTION mirv_vault.root_register(p_session bytea,p_id uuid,p_envelope bytea,p_external boolean) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 IF p_session IS NOT NULL THEN SELECT id INTO actor FROM mirv_auth.session_user(p_session) WHERE instance_admin;END IF;
 IF p_external IS NULL OR NOT p_external AND actor IS NULL OR p_session IS NOT NULL AND actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_id='00000000-0000-0000-0000-000000000000' OR p_envelope IS NULL THEN RAISE EXCEPTION 'invalid root' USING ERRCODE='22023'; END IF;
 IF EXISTS(SELECT 1 FROM mirv_vault.root_binding) OR EXISTS(SELECT 1 FROM mirv_vault.keys WHERE NOT p_external OR root_key_id<>p_id)
 OR (NOT p_external AND EXISTS(SELECT 1 FROM mirv_vault.records)) THEN RAISE EXCEPTION 'root already configured' USING ERRCODE='M0014'; END IF;
 INSERT INTO mirv_vault.root_binding(root_id,check_envelope) VALUES(p_id,p_envelope);
 INSERT INTO mirv_vault.root_events(actor_id,action,new_root_id) VALUES(actor,CASE WHEN p_external THEN 'bind' ELSE 'initialize' END,p_id);
 END
$$;
REVOKE ALL ON FUNCTION mirv_vault.root_probe(),mirv_vault.root_legacy_keys(),mirv_vault.root_register(bytea,uuid,bytea,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_vault.root_probe(),mirv_vault.root_legacy_keys(),mirv_vault.root_register(bytea,uuid,bytea,boolean) TO mirv_runtime;
CREATE OR REPLACE FUNCTION mirv_vault.catalog(p_token bytea,p_org uuid,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE a uuid; result jsonb;
 BEGIN
 IF p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000 THEN RAISE EXCEPTION 'invalid offset' USING ERRCODE='22023'; END IF;
 SELECT id INTO a FROM mirv_auth.session_user(p_token);
 IF a IS NULL OR (p_org IS NOT NULL AND NOT EXISTS(SELECT 1 FROM mirv.memberships m JOIN mirv.organizations o ON o.id=m.org_id WHERE m.user_id=a AND m.org_id=p_org AND o.archived_at IS NULL))
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.label,x.id),'[]'::jsonb) INTO result FROM (
 SELECT r.id,r.org_id,r.label,r.revision,r.acl_version,g.permissions,r.updated_at
 FROM mirv.memberships m JOIN mirv.organizations o ON o.id=m.org_id AND o.archived_at IS NULL
 JOIN mirv_vault.grants g ON g.org_id=m.org_id AND g.user_id=m.user_id
 JOIN mirv_vault.records r ON r.org_id=g.org_id AND r.id=g.record_id
 WHERE m.user_id=a AND (p_org IS NULL OR m.org_id=p_org) AND (g.permissions & 1)=1 AND r.archived_at IS NULL
 ORDER BY r.label,r.id LIMIT 100 OFFSET p_offset) x;
 RETURN result;
 END
$$;
