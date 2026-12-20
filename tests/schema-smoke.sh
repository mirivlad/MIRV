# Run against the isolated database created by compose-smoke.sh.
# shellcheck shell=bash
owner_sql() {
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db psql -X -h 127.0.0.1 -U mirv_owner -d mirv -v ON_ERROR_STOP=1 -At "$@"
}
runtime_sql() {
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_PASSWORD" db psql -X -h 127.0.0.1 -U mirv_runtime -d mirv -v ON_ERROR_STOP=1 -At "$@"
}
owner_sql <<'SQL'
INSERT INTO mirv.users(id,username,display_name) VALUES
 ('10000000-0000-4000-8000-000000000001','alice','Alice'),
 ('10000000-0000-4000-8000-000000000002','bob','Bob'),
 ('10000000-0000-4000-8000-000000000003','disabled','Disabled');
UPDATE mirv.users SET disabled=true WHERE username='disabled';
INSERT INTO mirv.organizations(id,name) VALUES
 ('20000000-0000-4000-8000-000000000001','Org A'),
 ('20000000-0000-4000-8000-000000000002','Org B');
INSERT INTO mirv.memberships(org_id,user_id,role) VALUES
 ('20000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001','owner'),
 ('20000000-0000-4000-8000-000000000002','10000000-0000-4000-8000-000000000002','viewer'),
 ('20000000-0000-4000-8000-000000000002','10000000-0000-4000-8000-000000000003','owner');
SQL
test "$(runtime_sql -c 'SELECT count(*) FROM mirv.organizations')" = 0
test "$(runtime_sql -c 'SELECT count(*) FROM mirv.users')" = 0
runtime_sql <<'SQL'
BEGIN;
SELECT set_config('mirv.actor_id','10000000-0000-4000-8000-000000000001',true);
SELECT set_config('mirv.org_id','20000000-0000-4000-8000-000000000001',true);
DO $$ BEGIN
 IF (SELECT count(*) FROM mirv.organizations)<>1 OR (SELECT name FROM mirv.organizations)<>'Org A' THEN RAISE EXCEPTION 'org isolation failed'; END IF;
 IF (SELECT count(*) FROM mirv.users)<>1 OR (SELECT count(*) FROM mirv.memberships)<>1 THEN RAISE EXCEPTION 'identity isolation failed'; END IF;
END $$;
INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type) VALUES
 ('20000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001','test','organization');
DO $$ BEGIN
 IF (SELECT count(*) FROM mirv.audit_events)<>1 THEN RAISE EXCEPTION 'audit read failed'; END IF;
 BEGIN
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type) VALUES
 ('20000000-0000-4000-8000-000000000002','10000000-0000-4000-8000-000000000001','test','organization');
 RAISE EXCEPTION 'cross-org write unexpectedly succeeded';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN
 DELETE FROM mirv.audit_events;
 RAISE EXCEPTION 'audit deletion unexpectedly succeeded';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
COMMIT;
DO $$ BEGIN
 IF (SELECT count(*) FROM mirv.organizations)<>0 THEN RAISE EXCEPTION 'context leaked after commit'; END IF;
END $$;
BEGIN;
SELECT set_config('mirv.actor_id','10000000-0000-4000-8000-000000000002',true);
SELECT set_config('mirv.org_id','20000000-0000-4000-8000-000000000002',true);
DO $$ BEGIN
 IF (SELECT name FROM mirv.organizations)<>'Org B' OR (SELECT count(*) FROM mirv.audit_events)<>0 THEN RAISE EXCEPTION 'viewer isolation failed'; END IF;
 BEGIN
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type) VALUES
 ('20000000-0000-4000-8000-000000000002','10000000-0000-4000-8000-000000000002','test','organization');
 RAISE EXCEPTION 'viewer write unexpectedly succeeded';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
ROLLBACK;
BEGIN;
SELECT set_config('mirv.actor_id','10000000-0000-4000-8000-000000000003',true);
DO $$ BEGIN
 IF (SELECT count(*) FROM mirv.organizations)<>0 THEN RAISE EXCEPTION 'disabled user access'; END IF;
END $$;
ROLLBACK;
SQL
echo 'PASS: RLS, tenant membership, transaction context, audit restrictions and disabled identity'
# Audit every private table and SECURITY DEFINER function, including new OAuth
# and integration tables. The runtime may call only explicit entry points.
test "$(owner_sql -c "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('mirv_auth','mirv_kb','mirv_dir','mirv_vault','mirv_inv','mirv_agent') AND c.relkind IN ('r','p','v','m','f') AND has_table_privilege('mirv_runtime',c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')")" = 0
test "$(owner_sql -c "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE n.nspname IN ('mirv','mirv_auth','mirv_kb','mirv_dir','mirv_vault','mirv_inv','mirv_agent') AND p.prosecdef AND a.grantee=0 AND a.privilege_type='EXECUTE'")" = 0
test "$(owner_sql -c "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('mirv','mirv_auth','mirv_kb','mirv_dir','mirv_vault','mirv_inv','mirv_agent') AND p.prosecdef AND NOT coalesce('search_path=pg_catalog'=ANY(p.proconfig),false)")" = 0
echo 'PASS: private schema access, SECURITY DEFINER execution and fixed search paths'
test "$(owner_sql -c "WITH seq AS MATERIALIZED (SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='mirv_agent' AND c.relkind='S') SELECT count(*) FROM seq WHERE has_sequence_privilege('mirv_runtime'::name, oid, 'USAGE,SELECT,UPDATE')")" = 0
test "$(owner_sql -c "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='mirv_agent' AND c.relkind IN ('r','p') AND (NOT c.relrowsecurity OR NOT c.relforcerowsecurity)")" = 0
test "$(owner_sql -c "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='mirv_agent' AND c.relkind='r' AND NOT EXISTS (SELECT 1 FROM pg_policies p WHERE p.schemaname='mirv_agent' AND p.tablename=c.relname)")" = 0
test "$(owner_sql -c "SELECT count(*) FROM information_schema.columns WHERE table_schema='mirv_agent' AND (column_name LIKE '%secret%' OR (column_name LIKE '%token%' AND column_name NOT LIKE '%digest%'))")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.schedules WHERE scope_type='global' AND kind='time' AND time_of_day='03:00' AND timezone='UTC' AND jitter_seconds=300")" = 1
echo 'PASS: agent fail-closed RLS, no direct sequence grants, digest-only columns and default global schedule'

"${dc[@]}" run --rm --no-deps migrate
test "$(owner_sql -c 'SELECT count(*) FROM public.mirv_schema_migrations')" = 38
test "$(owner_sql -c 'SELECT count(*) FROM mirv.users')" = 4
echo 'PASS: repeat migration preserved data'
owner_sql -c 'ALTER ROLE mirv_runtime BYPASSRLS'
if "${dc[@]}" run --rm --no-deps migrate; then echo 'Unsafe role accepted' >&2; exit 1; fi
test "$(curl --silent --output /dev/null --write-out '%{http_code}' "$base/readyz")" = 503
owner_sql -c 'ALTER ROLE mirv_runtime NOBYPASSRLS'
curl --fail --silent "$base/readyz" >/dev/null
echo 'PASS: unsafe runtime role refused'
checksum="$(owner_sql -c 'SELECT checksum FROM public.mirv_schema_migrations WHERE version=1')"
owner_sql -c "UPDATE public.mirv_schema_migrations SET checksum='tampered' WHERE version=1"
test "$(curl --silent --output /dev/null --write-out '%{http_code}' "$base/readyz")" = 503
if "${dc[@]}" run --rm --no-deps migrate; then echo 'Modified migration accepted' >&2; exit 1; fi
owner_sql -c "UPDATE public.mirv_schema_migrations SET checksum='$checksum' WHERE version=1"
curl --fail --silent "$base/readyz" >/dev/null
echo 'PASS: modified migration history rejected by migration and readiness'
owner_sql -c "INSERT INTO public.mirv_schema_migrations(version,checksum) VALUES(39,'future')"
if "${dc[@]}" run --rm --no-deps migrate; then echo 'Future schema accepted' >&2; exit 1; fi
test "$(curl --silent --output /dev/null --write-out '%{http_code}' "$base/readyz")" = 503
owner_sql -c "DELETE FROM public.mirv_schema_migrations WHERE version=39"
curl --fail --silent "$base/readyz" >/dev/null
echo 'PASS: future schema refused by older binary'
