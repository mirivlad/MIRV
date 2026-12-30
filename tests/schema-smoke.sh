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
test "$(owner_sql -c "SELECT count(*) FROM information_schema.columns WHERE table_schema='mirv_agent' AND table_name='artifact_releases' AND column_name IN ('key_id','signature')")" = 0
test "$(owner_sql -c "SELECT count(*) FROM information_schema.columns WHERE table_schema='mirv_agent' AND table_name='artifact_releases'")" = 9
echo 'PASS: agent fail-closed RLS, no direct sequence grants, digest-only columns and default global schedule'

"${dc[@]}" run --rm --no-deps migrate
test "$(owner_sql -c 'SELECT count(*) FROM public.mirv_schema_migrations')" = 59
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
owner_sql -c "INSERT INTO public.mirv_schema_migrations(version,checksum) VALUES(60,'future')"
if "${dc[@]}" run --rm --no-deps migrate; then echo 'Future schema accepted' >&2; exit 1; fi
test "$(curl --silent --output /dev/null --write-out '%{http_code}' "$base/readyz")" = 503
owner_sql -c "DELETE FROM public.mirv_schema_migrations WHERE version=60"
curl --fail --silent "$base/readyz" >/dev/null
echo 'PASS: future schema refused by older binary'
# The app's background worker calls scheduler_tick() every 30 seconds as
# mirv_runtime. Pause that call while the deterministic scheduler scenarios
# below use committed historical/future fixtures, then restore it below.
owner_sql -c "REVOKE EXECUTE ON FUNCTION mirv_agent.scheduler_tick(timestamptz) FROM mirv_runtime" >/dev/null
# Agent schedule hardening SQL checks (task 220)
AS_ORG='40000000-0000-4000-8000-000000000001'
AS_A1='40000000-0000-4000-8000-000000000002'
AS_A2='40000000-0000-4000-8000-000000000003'
AS_A3='40000000-0000-4000-8000-000000000004'
AS_A4='40000000-0000-4000-8000-000000000005'
AS_A5='40000000-0000-4000-8000-000000000006'
AS_A6='40000000-0000-4000-8000-000000000008'
AS_G='40000000-0000-4000-8000-000000000007'
owner_sql <<'SQL'
INSERT INTO mirv.organizations(id,name) VALUES ('40000000-0000-4000-8000-000000000001','ASChk');
INSERT INTO mirv_agent.agents(id,org_id,hostname,os,arch,agent_version,capabilities,enrolled_at) VALUES
 ('40000000-0000-4000-8000-000000000002','40000000-0000-4000-8000-000000000001','as-a1','linux','amd64','1.0.0','[]'::jsonb,'2026-01-01 00:00:00+00'::timestamptz),
 ('40000000-0000-4000-8000-000000000003','40000000-0000-4000-8000-000000000001','as-a2','linux','amd64','1.0.0','[]'::jsonb,'2026-01-01 00:00:00+00'::timestamptz),
 ('40000000-0000-4000-8000-000000000004','40000000-0000-4000-8000-000000000001','as-a3','linux','amd64','1.0.0','[]'::jsonb,'2026-01-01 00:00:00+00'::timestamptz),
 ('40000000-0000-4000-8000-000000000005','40000000-0000-4000-8000-000000000001','as-a4','linux','amd64','1.0.0','[]'::jsonb,'2026-01-01 00:00:00+00'::timestamptz),
 ('40000000-0000-4000-8000-000000000006','40000000-0000-4000-8000-000000000001','as-a5','linux','amd64','1.0.0','[]'::jsonb,'2026-01-01 00:00:00+00'::timestamptz),
 ('40000000-0000-4000-8000-000000000008','40000000-0000-4000-8000-000000000001','as-a6','linux','amd64','1.0.0','[]'::jsonb,'2026-01-01 00:00:00+00'::timestamptz)
ON CONFLICT (id) DO NOTHING;
INSERT INTO mirv_agent.groups(id,org_id,name,description) VALUES ('40000000-0000-4000-8000-000000000007','40000000-0000-4000-8000-000000000001','ASChkGroup','')
ON CONFLICT (id) DO NOTHING;
INSERT INTO mirv_agent.group_members(agent_id,org_id,group_id) VALUES
 ('40000000-0000-4000-8000-000000000002','40000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000007'),
 ('40000000-0000-4000-8000-000000000006','40000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000007')
ON CONFLICT DO NOTHING;
INSERT INTO mirv_agent.schedules(scope_type,scope_id,org_id,kind,interval_seconds,time_of_day,cron_expr,timezone,jitter_seconds,enabled) VALUES
 ('org','40000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000001','interval',3600,NULL,NULL,'UTC',0,true),
 ('group','40000000-0000-4000-8000-000000000007','40000000-0000-4000-8000-000000000001','interval',7200,NULL,NULL,'UTC',0,true),
 ('agent','40000000-0000-4000-8000-000000000002','40000000-0000-4000-8000-000000000001','interval',1800,NULL,NULL,'UTC',0,true),
 ('agent','40000000-0000-4000-8000-000000000004','40000000-0000-4000-8000-000000000001','cron',NULL,NULL,'0 12 * * *','UTC',0,true),
 ('agent','40000000-0000-4000-8000-000000000005','40000000-0000-4000-8000-000000000001','cron',NULL,NULL,'0 12 1 * *','UTC',0,true),
 ('agent','40000000-0000-4000-8000-000000000008','40000000-0000-4000-8000-000000000001','time',NULL,'03:15',NULL,'UTC',0,true)
ON CONFLICT DO NOTHING;
SQL
# a freshly enrolled agent is never_seen until its first authenticated poll
test "$(owner_sql -c "SELECT (mirv_agent.core_json('$AS_A1')::jsonb->>'status')")" = never_seen
# Type-specific canonical identifier normalization (migration 045).
test "$(owner_sql -c "SELECT mirv_agent.normalize_identifier('uuid','{4F9D2A7C-3B1E-4D8A-A6C5-2E7B9D0F1A3C}')")" = 4f9d2a7c-3b1e-4d8a-a6c5-2e7b9d0f1a3c
test "$(owner_sql -c "SELECT mirv_agent.normalize_identifier('uuid','4f9d2a7c3b1e4d8aa6c52e7b9d0f1a3c')")" = 4f9d2a7c-3b1e-4d8a-a6c5-2e7b9d0f1a3c
test "$(owner_sql -c "SELECT mirv_agent.normalize_identifier('uuid','{not-a-uuid}')")" = ""
test "$(owner_sql -c "SELECT mirv_agent.normalize_identifier('mac','AA-BB-CC-DD-EE-FF')")" = aa:bb:cc:dd:ee:ff
test "$(owner_sql -c "SELECT mirv_agent.normalize_identifier('mac','aabb.ccdd.eeff')")" = aa:bb:cc:dd:ee:ff
test "$(owner_sql -c "SELECT mirv_agent.normalize_identifier('mac','AA:BB:CC:DD:EE:ZZ')")" = ""
test "$(owner_sql -c "SELECT mirv_agent.normalize_identifier('mac','00:00:00:00:00:00')")" = ""
test "$(owner_sql -c "SELECT mirv_agent.normalize_identifier('serial',' ab-cd  1234 ')")" = "AB-CD 1234"
test "$(owner_sql -c "SELECT mirv_agent.normalize_identifier('serial','To be filled by O.E.M.')")" = ""
test "$(owner_sql -c "SELECT mirv_agent.normalize_identifier('edid_hash','SHA256:ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789')")" = sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789
test "$(owner_sql -c "SELECT mirv_agent.normalize_identifier('edid_hash','sha256:bad')")" = ""
# cron_valid matrix
test "$(owner_sql -c "SELECT mirv_agent.cron_valid('0 3 * * *')")" = t
test "$(owner_sql -c "SELECT mirv_agent.cron_valid('*/5 * * * *')")" = t
test "$(owner_sql -c "SELECT mirv_agent.cron_valid('0 3 * * 0')")" = t
test "$(owner_sql -c "SELECT mirv_agent.cron_valid('0 3 * * 7')")" = t
test "$(owner_sql -c "SELECT mirv_agent.cron_valid('1-5 9-17 * * *')")" = t
test "$(owner_sql -c "SELECT mirv_agent.cron_valid('bad')")" = f
test "$(owner_sql -c "SELECT mirv_agent.cron_valid('60 * * * *')")" = f
test "$(owner_sql -c "SELECT mirv_agent.cron_valid('* * * *')")" = f
test "$(owner_sql -c "SELECT mirv_agent.cron_valid('*/0 * * * *')")" = f
test "$(owner_sql -c "SELECT mirv_agent.cron_valid('5-1 * * * *')")" = f
test "$(owner_sql -c "SELECT mirv_agent.cron_valid('0 0 * * 8')")" = f
test "$(owner_sql -c "SELECT mirv_agent.cron_valid('')")" = f
# timezone_valid matrix
test "$(owner_sql -c "SELECT mirv_agent.timezone_valid('UTC')")" = t
test "$(owner_sql -c "SELECT mirv_agent.timezone_valid('Asia/Irkutsk')")" = t
test "$(owner_sql -c "SELECT mirv_agent.timezone_valid('Local')")" = f
test "$(owner_sql -c "SELECT mirv_agent.timezone_valid('Nope/Nope')")" = f
test "$(owner_sql -c "SELECT mirv_agent.timezone_valid('')")" = f
test "$(owner_sql -c "SELECT mirv_agent.timezone_valid('/etc')")" = f
# cron_match Sunday union (2026-01-04 is Sunday)
test "$(owner_sql -c "SELECT mirv_agent.cron_match('0 12 * * 0','2026-01-04 12:00:00+00'::timestamptz,'UTC')")" = t
test "$(owner_sql -c "SELECT mirv_agent.cron_match('0 12 * * 1','2026-01-04 12:00:00+00'::timestamptz,'UTC')")" = f
test "$(owner_sql -c "SELECT mirv_agent.cron_match('0 12 * * 7','2026-01-04 12:00:00+00'::timestamptz,'UTC')")" = t
test "$(owner_sql -c "SELECT mirv_agent.cron_match('0 12 * * 5-7','2026-01-04 12:00:00+00'::timestamptz,'UTC')")" = t
test "$(owner_sql -c "SELECT mirv_agent.cron_match('0 12 * * 1-5','2026-01-04 12:00:00+00'::timestamptz,'UTC')")" = f
test "$(owner_sql -c "SELECT mirv_agent.cron_match('0 12 * * 0','2026-01-05 12:00:00+00'::timestamptz,'UTC')")" = f
# Classic DOM/DOW OR when both day fields are restricted (2026-01-02 is Friday,
# 2026-01-13 is Tuesday); wildcard in either day field keeps AND semantics.
test "$(owner_sql -c "SELECT mirv_agent.cron_match('0 12 13 * 5','2026-01-02 12:00:00+00'::timestamptz,'UTC')")" = t
test "$(owner_sql -c "SELECT mirv_agent.cron_match('0 12 13 * 5','2026-01-13 12:00:00+00'::timestamptz,'UTC')")" = t
test "$(owner_sql -c "SELECT mirv_agent.cron_match('0 12 13 * 5','2026-01-12 12:00:00+00'::timestamptz,'UTC')")" = f
test "$(owner_sql -c "SELECT mirv_agent.cron_match('0 12 13 * *','2026-01-02 12:00:00+00'::timestamptz,'UTC')")" = f
test "$(owner_sql -c "SELECT mirv_agent.cron_match('0 12 * * 5','2026-01-02 12:00:00+00'::timestamptz,'UTC')")" = t
# cron_prev
test "$(owner_sql -c "SELECT (mirv_agent.cron_prev('0 12 * * *','2026-01-04 15:00:00+00'::timestamptz,'UTC') = '2026-01-04 12:00:00+00'::timestamptz)")" = t
test "$(owner_sql -c "SELECT (mirv_agent.cron_prev('0 12 * * *','2026-01-04 08:00:00+00'::timestamptz,'UTC') = '2026-01-03 12:00:00+00'::timestamptz)")" = t
test "$(owner_sql -c "SELECT (mirv_agent.cron_prev('30 9 * * *','2026-01-04 08:00:00+00'::timestamptz,'UTC') = '2026-01-03 09:30:00+00'::timestamptz)")" = t
# cron_next (strictly after start, timezone and Sunday handling)
test "$(owner_sql -c "SELECT (mirv_agent.cron_next('0 12 * * *','2026-01-04 15:00:00+00'::timestamptz,'UTC') = '2026-01-05 12:00:00+00'::timestamptz)")" = t
test "$(owner_sql -c "SELECT (mirv_agent.cron_next('0 12 * * *','2026-01-04 08:00:00+00'::timestamptz,'UTC') = '2026-01-04 12:00:00+00'::timestamptz)")" = t
test "$(owner_sql -c "SELECT (mirv_agent.cron_next('30 9 * * *','2026-01-04 08:00:00+00'::timestamptz,'UTC') = '2026-01-04 09:30:00+00'::timestamptz)")" = t
test "$(owner_sql -c "SELECT (mirv_agent.cron_next('*/5 * * * *','2026-01-04 12:03:30+00'::timestamptz,'UTC') = '2026-01-04 12:05:00+00'::timestamptz)")" = t
test "$(owner_sql -c "SELECT (mirv_agent.cron_next('0 12 * * 7','2026-01-04 08:00:00+00'::timestamptz,'UTC') = '2026-01-04 12:00:00+00'::timestamptz)")" = t
test "$(owner_sql -c "SELECT (mirv_agent.cron_next('0 12 1 * *','2026-01-05 10:00:00+00'::timestamptz,'UTC') = '2026-02-01 12:00:00+00'::timestamptz)")" = t
test "$(owner_sql -c "SELECT (mirv_agent.cron_next('0 12 29 2 *','2026-01-05 10:00:00+00'::timestamptz,'UTC') = '2028-02-29 12:00:00+00'::timestamptz)")" = t
test "$(owner_sql -c "SELECT (mirv_agent.cron_next('0 12 29 2 *','2096-03-01 00:00:00+00'::timestamptz,'UTC') = '2104-02-29 12:00:00+00'::timestamptz)")" = t
test "$(owner_sql -c "SELECT (mirv_agent.cron_next('0 12 * * *','2026-01-04 12:00:00+00'::timestamptz,'Asia/Irkutsk') = '2026-01-05 12:00:00+08'::timestamptz)")" = t
test "$(owner_sql -c "SELECT (mirv_agent.cron_next('0 12 13 * 5','2026-01-01 00:00:00+00'::timestamptz,'UTC') = '2026-01-02 12:00:00+00'::timestamptz)")" = t
test "$(owner_sql -c "SELECT (mirv_agent.cron_next('0 12 13 * 5','2026-01-12 13:00:00+00'::timestamptz,'UTC') = '2026-01-13 12:00:00+00'::timestamptz)")" = t
test "$(owner_sql -c "SELECT (mirv_agent.cron_next('0 12 * * 5-7','2026-01-04 00:00:00+00'::timestamptz,'UTC') = '2026-01-04 12:00:00+00'::timestamptz)")" = t
# DST gap and overlap semantics shared with Go: America/New_York
# 2026-03-08 02:30 does not exist (skip); 2026-11-01 01:30 repeats.
test "$(owner_sql -c "SELECT (mirv_agent.cron_next('30 2 * * *','2026-03-07 12:00:00+00'::timestamptz,'America/New_York') = '2026-03-09 06:30:00+00'::timestamptz)")" = t
test "$(owner_sql -c "SELECT (mirv_agent.cron_next('30 1 * * *','2026-11-01 00:00:00+00'::timestamptz,'America/New_York') = '2026-11-01 05:30:00+00'::timestamptz)")" = t
test "$(owner_sql -c "SELECT (mirv_agent.cron_next('30 1 * * *','2026-11-01 05:30:00+00'::timestamptz,'America/New_York') = '2026-11-01 06:30:00+00'::timestamptz)")" = t
test "$(owner_sql -c "SELECT (mirv_agent.cron_next('30 1 * * *','2026-11-01 06:30:00+00'::timestamptz,'America/New_York') = '2026-11-02 06:30:00+00'::timestamptz)")" = t
test "$(owner_sql -c "SELECT (mirv_agent.cron_prev('30 1 * * *','2026-11-01 06:45:00+00'::timestamptz,'America/New_York') = '2026-11-01 06:30:00+00'::timestamptz)")" = t
# Unified deterministic jitter vector matches Go schedule tests.
test "$(owner_sql -c "SELECT mirv_agent.schedule_jitter('11111111-1111-4111-8111-111111111111','22222222-2222-4222-8222-222222222222','agent','33333333-3333-4333-8333-333333333333','2026-01-05 11:00:00+00'::timestamptz,300)")" = 65
test "$(owner_sql -c "SELECT mirv_agent.schedule_jitter('11111111-1111-4111-8111-111111111111','22222222-2222-4222-8222-222222222222','agent','33333333-3333-4333-8333-333333333333','2026-01-05 11:00:00+00'::timestamptz,0)")" = 0
# strict trigger rejects invalid cron/timezone and unknown scope
owner_sql <<'SQL'
DO $$ BEGIN
  INSERT INTO mirv_agent.schedules(scope_type,scope_id,org_id,kind,cron_expr,timezone,jitter_seconds,enabled)
  VALUES('global',NULL,NULL,'cron','bad cron','UTC',0,true);
  RAISE EXCEPTION 'invalid cron accepted';
EXCEPTION WHEN OTHERS THEN NULL;
END $$;
DO $$ BEGIN
  INSERT INTO mirv_agent.schedules(scope_type,scope_id,org_id,kind,time_of_day,timezone,jitter_seconds,enabled)
  VALUES('global',NULL,NULL,'time','03:00','Local',0,true);
  RAISE EXCEPTION 'invalid timezone accepted';
EXCEPTION WHEN OTHERS THEN NULL;
END $$;
DO $$ BEGIN
  INSERT INTO mirv_agent.schedules(scope_type,scope_id,org_id,kind,time_of_day,timezone,jitter_seconds,enabled)
  VALUES('group','00000000-0000-0000-0000-000000000000','40000000-0000-4000-8000-000000000001','time','03:00','UTC',0,true);
  RAISE EXCEPTION 'invalid scope accepted';
EXCEPTION WHEN OTHERS THEN NULL;
END $$;
SQL
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.schedules WHERE cron_expr='bad cron' OR timezone='Local'")" = 0
# priority: agent > group > org > global
test "$(owner_sql -c "SELECT (s->>'scope_type') FROM mirv_agent.effective_schedule('$AS_A1') s")" = agent
test "$(owner_sql -c "SELECT (s->>'interval_seconds') FROM mirv_agent.effective_schedule('$AS_A1') s")" = 1800
test "$(owner_sql -c "SELECT (s->>'scope_type') FROM mirv_agent.effective_schedule('$AS_A5') s")" = group
test "$(owner_sql -c "SELECT (s->>'interval_seconds') FROM mirv_agent.effective_schedule('$AS_A5') s")" = 7200
test "$(owner_sql -c "SELECT (s->>'scope_type') FROM mirv_agent.effective_schedule('$AS_A2') s")" = org
# disabled override: highest priority disabled still wins
owner_sql -c "UPDATE mirv_agent.schedules SET enabled=false WHERE scope_type='agent' AND scope_id='$AS_A1';"
test "$(owner_sql -c "SELECT (s->>'scope_type') FROM mirv_agent.effective_schedule('$AS_A1') s")" = agent
test "$(owner_sql -c "SELECT (s->>'enabled') FROM mirv_agent.effective_schedule('$AS_A1') s")" = false
# scheduler_tick S1 (TMS #230 no catch-up): p_now=2026-01-01 02:00:00+00.
# No old occurrences are materialized. Each enabled schedule gets exactly
# one future pending request: org interval (A2) 03:00, group interval (A5)
# 04:00, agent interval (A1) is disabled, daily cron (A3) 12:00, monthly
# cron (A4) 12:00, time schedule (A6) 03:15.
test "$(owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-01 02:00:00+00'::timestamptz)")" = 5
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests")" = 5
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE state='pending' AND kind='inventory' AND reason='schedule'")" = 5
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE scheduled_for <= '2026-01-01 02:00:00+00'::timestamptz")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A1'")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A2'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A5'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A3'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A4'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A6'")" = 1
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.requests WHERE agent_id='$AS_A2'")" = '2026-01-01 03:00:00+00'
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.requests WHERE agent_id='$AS_A5'")" = '2026-01-01 04:00:00+00'
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.requests WHERE agent_id='$AS_A3'")" = '2026-01-01 12:00:00+00'
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.requests WHERE agent_id='$AS_A4'")" = '2026-01-01 12:00:00+00'
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.requests WHERE agent_id='$AS_A6'")" = '2026-01-01 03:15:00+00'
test "$(owner_sql -c "SELECT count(*) FROM (SELECT DISTINCT agent_id,schedule_id,scheduled_for FROM mirv_agent.requests) d")" = 5
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.request_events WHERE from_state IS NULL AND to_state='pending'")" = 5
# restart with the same p_now must not duplicate or add further future requests
test "$(owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-01 02:00:00+00'::timestamptz)")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests")" = 5
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.request_events")" = 5
# scheduler_tick S2: p_now=2026-01-05 10:00:00+00 after requests cleared.
# Old missed occurrences are skipped without stopping future ones and without
# creating backlog: A2 2026-01-05 11:00, A5 2026-01-05 12:00, A3
# 2026-01-05 12:00, A4 2026-02-01 12:00, A6 2026-01-06 03:15.
owner_sql <<'SQL'
DELETE FROM mirv_agent.request_events;
DELETE FROM mirv_agent.requests;
SQL
test "$(owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 10:00:00+00'::timestamptz)")" = 5
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests")" = 5
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE scheduled_for <= '2026-01-05 10:00:00+00'::timestamptz")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A1'")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A2'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A5'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A3'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A4'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A6'")" = 1
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.requests WHERE agent_id='$AS_A2'")" = '2026-01-05 11:00:00+00'
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.requests WHERE agent_id='$AS_A5'")" = '2026-01-05 12:00:00+00'
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.requests WHERE agent_id='$AS_A3'")" = '2026-01-05 12:00:00+00'
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.requests WHERE agent_id='$AS_A4'")" = '2026-02-01 12:00:00+00'
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.requests WHERE agent_id='$AS_A6'")" = '2026-01-06 03:15:00+00'
test "$(owner_sql -c "SELECT count(*) FROM (SELECT DISTINCT agent_id,schedule_id,scheduled_for FROM mirv_agent.requests) d")" = 5
test "$(owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 10:00:00+00'::timestamptz)")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests")" = 5
# Offline coalescing without expiry or lease: while the agent is offline the
# overdue 11:00 occurrence for A2 stays as the single active pending request.
# Repeated ticks must not accumulate a backlog or expire the request; the next
# collection remains the latest scheduled intent.
for tick_at in '2026-01-05 10:30:00+00' '2026-01-05 11:00:00+00' '2026-01-05 12:00:00+00' '2026-01-05 13:00:00+00' '2026-01-05 14:00:00+00'; do
  test "$(owner_sql -c "SELECT mirv_agent.scheduler_tick('$tick_at'::timestamptz)")" = 0
  test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests")" = 5
  test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A2'")" = 1
  test "$(owner_sql -c "SELECT state FROM mirv_agent.requests WHERE agent_id='$AS_A2'")" = pending
  test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.requests WHERE agent_id='$AS_A2'")" = '2026-01-05 11:00:00+00'
done
# Reconnect/executing: while the scheduled inventory is running, the
# scheduler must not cancel it or materialize another one.
owner_sql -c "UPDATE mirv_agent.requests SET state='running',version=version+1 WHERE agent_id='$AS_A2' AND scheduled_for='2026-01-05 11:00:00+00'::timestamptz;"
test "$(owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 14:00:00+00'::timestamptz)")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A2'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A2' AND state='running' AND scheduled_for='2026-01-05 11:00:00+00'")" = 1
# Reconnect/complete: the agent finishes that inventory. The next tick
# materializes one following future occurrence (15:00) without a duplicate
# collection or reviving missed occurrences.
owner_sql -c "UPDATE mirv_agent.requests SET state='succeeded',version=version+1 WHERE agent_id='$AS_A2' AND scheduled_for='2026-01-05 11:00:00+00'::timestamptz;"
test "$(owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 14:00:00+00'::timestamptz)")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A2' AND scheduled_for='2026-01-05 15:00:00+00' AND state='pending'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A2' AND scheduled_for='2026-01-05 11:00:00+00' AND state='succeeded'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A2' AND scheduled_for < '2026-01-05 11:00:00+00'")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A2'")" = 2
test "$(owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 14:00:00+00'::timestamptz)")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A2'")" = 2
# Coalescing cancels the older pending scheduled inventory when a newer manual
# inventory request arrives; the manual request is never canceled by the
# scheduler and blocks new scheduled materialization until it is terminal.
manual_a2="$(owner_sql -c "SELECT mirv_agent.new_request('$AS_ORG','$AS_A2','inventory','manual','{}'::jsonb,NULL,NULL,NULL,NULL)")"
test "$(owner_sql -c "SELECT state FROM mirv_agent.requests WHERE agent_id='$AS_A2' AND reason='schedule' AND scheduled_for='2026-01-05 15:00:00+00'")" = canceled
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.request_events WHERE request_id IN (SELECT id FROM mirv_agent.requests WHERE agent_id='$AS_A2' AND reason='schedule' AND scheduled_for='2026-01-05 15:00:00+00') AND to_state='canceled' AND details->>'reason'='coalesced'")" = 1
test "$(owner_sql -c "SELECT state FROM mirv_agent.requests WHERE id='$manual_a2' AND reason='manual'")" = pending
test "$(owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 14:00:00+00'::timestamptz)")" = 0
test "$(owner_sql -c "SELECT state FROM mirv_agent.requests WHERE id='$manual_a2' AND reason='manual'")" = pending
# Jitter remains deterministic per agent/schedule/candidate and is folded into
# scheduled_for: an offline schedule with jitter gets one active request with
# the same scheduled_for on repeated materialization.
AS_A7='40000000-0000-4000-8000-000000000009'
owner_sql <<SQL
INSERT INTO mirv_agent.agents(id,org_id,hostname,os,arch,agent_version,capabilities,enrolled_at) VALUES
 ('$AS_A7','$AS_ORG','as-a7','linux','amd64','1.0.0','[]'::jsonb,'2026-01-05 00:00:00+00'::timestamptz)
ON CONFLICT (id) DO NOTHING;
INSERT INTO mirv_agent.schedules(scope_type,scope_id,org_id,kind,interval_seconds,timezone,jitter_seconds,enabled) VALUES
 ('agent','$AS_A7','$AS_ORG','interval',3600,'UTC',300,true)
ON CONFLICT DO NOTHING;
SQL
test "$(owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 10:00:00+00'::timestamptz)")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A7'")" = 1
test "$(owner_sql -c "SELECT (scheduled_for >= '2026-01-05 11:00:00+00'::timestamptz AND scheduled_for <= '2026-01-05 11:05:00+00'::timestamptz) FROM mirv_agent.requests WHERE agent_id='$AS_A7'")" = t
test "$(owner_sql -c "SELECT (scheduled_for = '2026-01-05 11:00:00+00'::timestamptz + make_interval(secs=>(mirv_agent.schedule_jitter(agent_id,schedule_id,'agent',agent_id,'2026-01-05 11:00:00+00'::timestamptz,300))::double precision)) FROM mirv_agent.requests WHERE agent_id='$AS_A7'")" = t
jitter_scheduled="$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.requests WHERE agent_id='$AS_A7'")"
test "$(owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 10:00:00+00'::timestamptz)")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.requests WHERE agent_id='$AS_A7'")" = 1
owner_sql <<SQL
DELETE FROM mirv_agent.request_events WHERE request_id IN (SELECT id FROM mirv_agent.requests WHERE agent_id='$AS_A7');
DELETE FROM mirv_agent.requests WHERE agent_id='$AS_A7';
SQL
test "$(owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 10:00:00+00'::timestamptz)")" = 1
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.requests WHERE agent_id='$AS_A7'")" = "$jitter_scheduled"
# Time rules use the same DST gap/overlap resolution through scheduler_tick.
owner_sql <<'SQL'
BEGIN;
INSERT INTO mirv.organizations(id,name) VALUES
 ('50000000-0000-4000-8000-000000000098','DST schedule');
INSERT INTO mirv_agent.agents(id,org_id,hostname,os,arch,agent_version,capabilities,enrolled_at) VALUES
 ('50000000-0000-4000-8000-000000000098','50000000-0000-4000-8000-000000000098','dst-agent','linux','amd64','1.0.0','[]'::jsonb,'2026-03-01 00:00:00+00'::timestamptz);
INSERT INTO mirv_agent.schedules(scope_type,scope_id,org_id,kind,time_of_day,timezone,jitter_seconds,enabled) VALUES
 ('agent','50000000-0000-4000-8000-000000000098','50000000-0000-4000-8000-000000000098','time','02:30','America/New_York',0,true);
DO $$
DECLARE got timestamptz;
BEGIN
 PERFORM mirv_agent.scheduler_tick('2026-03-07 12:00:00+00'::timestamptz);
 SELECT scheduled_for INTO got FROM mirv_agent.requests
  WHERE agent_id='50000000-0000-4000-8000-000000000098' AND state='pending';
 IF got<>'2026-03-09 06:30:00+00'::timestamptz THEN RAISE EXCEPTION 'time gap got %',got; END IF;
 UPDATE mirv_agent.requests SET state='succeeded' WHERE agent_id='50000000-0000-4000-8000-000000000098';
 UPDATE mirv_agent.schedules SET time_of_day='01:30' WHERE scope_type='agent' AND scope_id='50000000-0000-4000-8000-000000000098';
 PERFORM mirv_agent.scheduler_tick('2026-11-01 00:00:00+00'::timestamptz);
 SELECT scheduled_for INTO got FROM mirv_agent.requests WHERE agent_id='50000000-0000-4000-8000-000000000098' AND state='pending';
 IF got<>'2026-11-01 05:30:00+00'::timestamptz THEN RAISE EXCEPTION 'time overlap first got %',got; END IF;
 UPDATE mirv_agent.requests SET state='succeeded' WHERE agent_id='50000000-0000-4000-8000-000000000098';
 PERFORM mirv_agent.scheduler_tick('2026-11-01 05:30:00+00'::timestamptz);
 SELECT scheduled_for INTO got FROM mirv_agent.requests WHERE agent_id='50000000-0000-4000-8000-000000000098' AND state='pending';
 IF got<>'2026-11-01 06:30:00+00'::timestamptz THEN RAISE EXCEPTION 'time overlap second got %',got; END IF;
 UPDATE mirv_agent.requests SET state='succeeded' WHERE agent_id='50000000-0000-4000-8000-000000000098';
 PERFORM mirv_agent.scheduler_tick('2026-11-01 06:30:00+00'::timestamptz);
 SELECT scheduled_for INTO got FROM mirv_agent.requests WHERE agent_id='50000000-0000-4000-8000-000000000098' AND state='pending';
 IF got<>'2026-11-02 06:30:00+00'::timestamptz THEN RAISE EXCEPTION 'time overlap next got %',got; END IF;
END $$;
ROLLBACK;
SQL
# Scheduler load regression (TMS #230): a 10k-agent fleet with the default
# fleet-wide time rule previously exceeded the worker's 10s statement timeout
# through per-agent queries and rolled back every tick. Materializing and
# repeat/roll ticks must finish within 10s with exact counts, deterministic
# scheduled_for jitter and no backlog. The transaction is rolled back to keep
# the fixture isolated.
owner_sql <<'SQL'
BEGIN;
SET LOCAL statement_timeout='10s';
CREATE TEMP TABLE scheduler_load_ticks(step text PRIMARY KEY,tick_created integer) ON COMMIT DROP;
INSERT INTO mirv.organizations(id,name) VALUES
 ('50000000-0000-4000-8000-000000000099','Scheduler Load');
INSERT INTO mirv_agent.agents(org_id,hostname,os,arch,agent_version,capabilities,enrolled_at)
SELECT '50000000-0000-4000-8000-000000000099','load-'||g,'linux','amd64','1.0.0','[]'::jsonb,'2026-01-01 00:00:00+00'::timestamptz
FROM generate_series(1,10000) g;
-- Each tick is its own statement under the worker's 10s timeout, so a slow
-- tick fails the regression instead of hiding in one aggregate block.
INSERT INTO scheduler_load_ticks(step,tick_created)
 SELECT 'first',mirv_agent.scheduler_tick('2026-01-05 14:00:00+00'::timestamptz);
DO $$
DECLARE active integer; total integer; next_at timestamptz; created integer;
BEGIN
 SELECT tick_created INTO created FROM scheduler_load_ticks WHERE step='first';
 SELECT count(*),min(scheduled_for) INTO active,next_at FROM mirv_agent.requests c
  JOIN mirv_agent.agents a ON a.id=c.agent_id
  WHERE a.org_id='50000000-0000-4000-8000-000000000099' AND c.state IN ('pending','running');
 IF created<>10000 OR active<>10000 OR next_at<'2026-01-06 03:00:00+00'::timestamptz
  OR next_at>'2026-01-06 03:05:00+00'::timestamptz THEN
  RAISE EXCEPTION 'load first tick created=% active=% next=%',created,active,next_at;
 END IF;
END $$;
INSERT INTO scheduler_load_ticks(step,tick_created)
 SELECT 'repeat',mirv_agent.scheduler_tick('2026-01-05 14:00:00+00'::timestamptz);
DO $$
DECLARE total integer; created integer;
BEGIN
 SELECT tick_created INTO created FROM scheduler_load_ticks WHERE step='repeat';
 SELECT count(*) INTO total FROM mirv_agent.requests c JOIN mirv_agent.agents a ON a.id=c.agent_id
  WHERE a.org_id='50000000-0000-4000-8000-000000000099';
 IF created<>0 OR total<>10000 THEN RAISE EXCEPTION 'load repeat tick created=% total=%',created,total; END IF;
END $$;
INSERT INTO scheduler_load_ticks(step,tick_created)
 SELECT 'roll',mirv_agent.scheduler_tick('2026-01-08 06:00:00+00'::timestamptz);
DO $$
DECLARE active integer; pending integer; total integer; next_at timestamptz; created integer;
BEGIN
 SELECT tick_created INTO created FROM scheduler_load_ticks WHERE step='roll';
 SELECT count(*) FILTER (WHERE c.state='pending'),
  count(*) FILTER (WHERE c.state IN ('pending','running')),
  min(c.scheduled_for) FILTER (WHERE c.state IN ('pending','running'))
  INTO pending,active,next_at
  FROM mirv_agent.requests c JOIN mirv_agent.agents a ON a.id=c.agent_id
  WHERE a.org_id='50000000-0000-4000-8000-000000000099';
 SELECT count(*) INTO total FROM mirv_agent.requests c JOIN mirv_agent.agents a ON a.id=c.agent_id
  WHERE a.org_id='50000000-0000-4000-8000-000000000099';
 IF created<>0 OR pending<>10000 OR active<>10000 OR total<>10000
  OR next_at<'2026-01-06 03:00:00+00'::timestamptz OR next_at>'2026-01-06 03:05:00+00'::timestamptz THEN
  RAISE EXCEPTION 'load roll tick created=% pending=% active=% total=% next=%',created,pending,active,total,next_at;
 END IF;
END $$;
ROLLBACK;
SQL
# Scheduler effective-change cleanup regression (TMS #230): under the
# scheduler lock only pending outdated-rule scheduled inventory is canceled
# with events; running requests stay intact and block new scheduled requests
# until terminal; manual pending inventory is untouched and blocks scheduled
# creation; mixed schedules with accumulated history on a moderate fleet stay
# bounded.
owner_sql <<'SQL'
BEGIN;
INSERT INTO mirv.organizations(id,name) VALUES
 ('50000000-0000-4000-8000-000000000096','Schedule Change');
INSERT INTO mirv_agent.agents(id,org_id,hostname,os,arch,agent_version,capabilities,enrolled_at) VALUES
 ('50000000-0000-4000-8000-000000000101','50000000-0000-4000-8000-000000000096','sc-a1','linux','amd64','1.0.0','[]'::jsonb,'2026-01-05 08:00:00+00'),
 ('50000000-0000-4000-8000-000000000102','50000000-0000-4000-8000-000000000096','sc-a2','linux','amd64','1.0.0','[]'::jsonb,'2026-01-05 08:00:00+00'),
 ('50000000-0000-4000-8000-000000000103','50000000-0000-4000-8000-000000000096','sc-a3','linux','amd64','1.0.0','[]'::jsonb,'2026-01-05 08:00:00+00'),
 ('50000000-0000-4000-8000-000000000104','50000000-0000-4000-8000-000000000096','sc-a4','linux','amd64','1.0.0','[]'::jsonb,'2026-01-05 08:00:00+00'),
 ('50000000-0000-4000-8000-000000000105','50000000-0000-4000-8000-000000000096','sc-a5','linux','amd64','1.0.0','[]'::jsonb,'2026-01-05 08:00:00+00');
INSERT INTO mirv_agent.groups(id,org_id,name,description) VALUES
 ('50000000-0000-4000-8000-000000000400','50000000-0000-4000-8000-000000000096','SC Fleet Group','');
INSERT INTO mirv_agent.schedules(id,scope_type,scope_id,org_id,kind,interval_seconds,time_of_day,cron_expr,timezone,jitter_seconds,enabled,updated_at) VALUES
 ('50000000-0000-4000-8000-000000000200','org','50000000-0000-4000-8000-000000000096','50000000-0000-4000-8000-000000000096','interval',1800,NULL,NULL,'UTC',0,true,'2026-01-05 09:00:00+00'),
 ('50000000-0000-4000-8000-000000000201','agent','50000000-0000-4000-8000-000000000101','50000000-0000-4000-8000-000000000096','interval',1800,NULL,NULL,'UTC',0,true,'2026-01-05 10:15:00+00'),
 ('50000000-0000-4000-8000-000000000202','agent','50000000-0000-4000-8000-000000000102','50000000-0000-4000-8000-000000000096','interval',3600,NULL,NULL,'UTC',0,false,'2026-01-05 10:15:00+00'),
 ('50000000-0000-4000-8000-000000000203','agent','50000000-0000-4000-8000-000000000103','50000000-0000-4000-8000-000000000096','interval',1800,NULL,NULL,'UTC',0,true,'2026-01-05 10:15:00+00'),
 ('50000000-0000-4000-8000-000000000204','agent','50000000-0000-4000-8000-000000000104','50000000-0000-4000-8000-000000000096','interval',3600,NULL,NULL,'UTC',0,true,'2026-01-05 09:00:00+00'),
 ('50000000-0000-4000-8000-000000000205','agent','50000000-0000-4000-8000-000000000105','50000000-0000-4000-8000-000000000096','interval',3600,NULL,NULL,'UTC',0,true,'2026-01-05 09:00:00+00'),
 ('50000000-0000-4000-8000-000000000210','group','50000000-0000-4000-8000-000000000400','50000000-0000-4000-8000-000000000096','interval',3600,NULL,NULL,'UTC',0,true,'2026-01-05 09:00:00+00');
INSERT INTO mirv_agent.requests(id,org_id,agent_id,kind,reason,payload,schedule_id,scheduled_for,state,created_at) VALUES
 ('50000000-0000-4000-8000-000000000301','50000000-0000-4000-8000-000000000096','50000000-0000-4000-8000-000000000101','inventory','schedule','{}'::jsonb,'50000000-0000-4000-8000-000000000201','2026-01-05 10:00:00+00','pending','2026-01-05 09:30:00+00'),
 ('50000000-0000-4000-8000-000000000311','50000000-0000-4000-8000-000000000096','50000000-0000-4000-8000-000000000101','inventory','manual','{}'::jsonb,NULL,NULL,'pending','2026-01-05 09:40:00+00'),
 ('50000000-0000-4000-8000-000000000302','50000000-0000-4000-8000-000000000096','50000000-0000-4000-8000-000000000102','inventory','schedule','{}'::jsonb,'50000000-0000-4000-8000-000000000202','2026-01-05 10:00:00+00','pending','2026-01-05 09:30:00+00'),
 ('50000000-0000-4000-8000-000000000303','50000000-0000-4000-8000-000000000096','50000000-0000-4000-8000-000000000103','inventory','schedule','{}'::jsonb,'50000000-0000-4000-8000-000000000203','2026-01-05 10:00:00+00','running','2026-01-05 09:30:00+00'),
 ('50000000-0000-4000-8000-000000000304','50000000-0000-4000-8000-000000000096','50000000-0000-4000-8000-000000000104','inventory','schedule','{}'::jsonb,'50000000-0000-4000-8000-000000000204','2026-01-05 10:00:00+00','pending','2026-01-05 09:30:00+00'),
 ('50000000-0000-4000-8000-000000000305','50000000-0000-4000-8000-000000000096','50000000-0000-4000-8000-000000000105','inventory','schedule','{}'::jsonb,'50000000-0000-4000-8000-000000000205','2026-01-05 10:00:00+00','pending','2026-01-05 09:30:00+00');
-- Moderate fleet with mixed effective schedules (disabled agent override,
-- agent time, group interval, org interval) and accumulated terminal history.
INSERT INTO mirv_agent.agents(id,org_id,hostname,os,arch,agent_version,capabilities,enrolled_at)
SELECT ('50000000-0000-4000-8000-'||lpad((1000+g)::text,12,'0'))::uuid,
 '50000000-0000-4000-8000-000000000096','fleet-'||g,'linux','amd64','1.0.0','[]'::jsonb,'2026-01-05 08:00:00+00'
FROM generate_series(1,150) g;
INSERT INTO mirv_agent.group_members(agent_id,org_id,group_id)
SELECT ('50000000-0000-4000-8000-'||lpad((1000+g)::text,12,'0'))::uuid,
 '50000000-0000-4000-8000-000000000096','50000000-0000-4000-8000-000000000400'
FROM generate_series(1,150) g WHERE g%5=0;
INSERT INTO mirv_agent.schedules(scope_type,scope_id,org_id,kind,interval_seconds,time_of_day,cron_expr,timezone,jitter_seconds,enabled,updated_at)
SELECT 'agent',('50000000-0000-4000-8000-'||lpad((1000+g)::text,12,'0'))::uuid,
 '50000000-0000-4000-8000-000000000096','interval',3600,NULL,NULL,'UTC',0,false,'2026-01-05 10:15:00+00'
FROM generate_series(1,150) g WHERE g%3=0;
INSERT INTO mirv_agent.schedules(scope_type,scope_id,org_id,kind,interval_seconds,time_of_day,cron_expr,timezone,jitter_seconds,enabled,updated_at)
SELECT 'agent',('50000000-0000-4000-8000-'||lpad((1000+g)::text,12,'0'))::uuid,
 '50000000-0000-4000-8000-000000000096','time',NULL,'10:45',NULL,'UTC',0,true,'2026-01-05 09:00:00+00'
FROM generate_series(1,150) g WHERE g%7=0 AND g%3<>0;
INSERT INTO mirv_agent.requests(org_id,agent_id,kind,reason,payload,schedule_id,scheduled_for,state,created_at)
SELECT '50000000-0000-4000-8000-000000000096',
 ('50000000-0000-4000-8000-'||lpad((1000+g)::text,12,'0'))::uuid,
 'inventory','schedule','{}'::jsonb,'50000000-0000-4000-8000-000000000200',
 '2026-01-05 09:30:00+00','pending','2026-01-05 08:30:00+00'
FROM generate_series(1,150) g;
INSERT INTO mirv_agent.requests(org_id,agent_id,kind,reason,payload,schedule_id,scheduled_for,state,created_at)
SELECT '50000000-0000-4000-8000-000000000096',
 ('50000000-0000-4000-8000-'||lpad((1000+g)::text,12,'0'))::uuid,
 'inventory','schedule','{}'::jsonb,'50000000-0000-4000-8000-000000000200',
 '2025-01-01 00:00:00+00'::timestamptz+make_interval(mins=>g*100+h),
 CASE h%3 WHEN 0 THEN 'succeeded' WHEN 1 THEN 'failed' ELSE 'canceled' END,
 '2025-01-01 00:00:00+00'::timestamptz+make_interval(mins=>g*100+h)
FROM generate_series(1,150) g CROSS JOIN generate_series(1,20) h;
DO $$
DECLARE
 created integer;
 rq record;
 active_fleet integer;
 old_canceled integer;
 history integer;
 events integer;
 disabled_active integer;
 time_active integer;
 group_active integer;
 org_active integer;
BEGIN
 -- Switch A4 away from its agent override to the org fallback rule.
 DELETE FROM mirv_agent.schedules WHERE id='50000000-0000-4000-8000-000000000204';

 created:=mirv_agent.scheduler_tick('2026-01-05 10:20:00+00'::timestamptz);
 IF created<>101 THEN RAISE EXCEPTION 'change tick created %, want 101',created; END IF;

 -- Stale pending scheduled request is canceled with an event; pending manual
 -- inventory is untouched and prevents a second inventory request.
 SELECT * INTO rq FROM mirv_agent.requests WHERE id='50000000-0000-4000-8000-000000000301';
 IF rq.state<>'canceled' THEN RAISE EXCEPTION 'stale A1 request state %',rq.state; END IF;
 IF NOT EXISTS(SELECT 1 FROM mirv_agent.request_events e WHERE e.request_id=rq.id AND e.from_state='pending' AND e.to_state='canceled' AND e.actor_type='system' AND e.details->>'reason'='schedule_changed') THEN
  RAISE EXCEPTION 'stale A1 cancellation event missing';
 END IF;
 IF (SELECT count(*) FROM mirv_agent.requests WHERE agent_id='50000000-0000-4000-8000-000000000101' AND reason='schedule' AND state IN ('pending','running'))<>0 THEN
  RAISE EXCEPTION 'A1 scheduled request created while manual pending';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM mirv_agent.requests WHERE id='50000000-0000-4000-8000-000000000311' AND reason='manual' AND state='pending') THEN
  RAISE EXCEPTION 'manual request was canceled or delivered';
 END IF;
 -- Completing the manual request releases one new effective-schedule request.
 UPDATE mirv_agent.requests SET state='succeeded',version=version+1 WHERE id='50000000-0000-4000-8000-000000000311';
 created:=mirv_agent.scheduler_tick('2026-01-05 10:20:00+00'::timestamptz);
 IF created<>1 THEN RAISE EXCEPTION 'A1 release created %, want 1',created; END IF;
 IF (SELECT count(*) FROM mirv_agent.requests WHERE agent_id='50000000-0000-4000-8000-000000000101' AND reason='schedule' AND state IN ('pending','running'))<>1
  OR NOT EXISTS(SELECT 1 FROM mirv_agent.requests WHERE agent_id='50000000-0000-4000-8000-000000000101' AND reason='schedule' AND state='pending' AND schedule_id='50000000-0000-4000-8000-000000000201' AND scheduled_for='2026-01-05 10:30:00+00'::timestamptz) THEN
  RAISE EXCEPTION 'A1 new effective-schedule request missing';
 END IF;

 SELECT * INTO rq FROM mirv_agent.requests WHERE id='50000000-0000-4000-8000-000000000302';
 IF rq.state<>'canceled' OR NOT EXISTS(SELECT 1 FROM mirv_agent.request_events e WHERE e.request_id=rq.id AND e.from_state='pending' AND e.to_state='canceled' AND e.details->>'reason'='schedule_changed') THEN
  RAISE EXCEPTION 'disabled schedule stale request not canceled with event';
 END IF;
 IF EXISTS(SELECT 1 FROM mirv_agent.requests WHERE agent_id='50000000-0000-4000-8000-000000000102' AND state IN ('pending','running')) THEN
  RAISE EXCEPTION 'disabled schedule materialized an active request';
 END IF;

 SELECT * INTO rq FROM mirv_agent.requests WHERE id='50000000-0000-4000-8000-000000000304';
 IF rq.state<>'canceled' OR NOT EXISTS(SELECT 1 FROM mirv_agent.request_events e WHERE e.request_id=rq.id AND e.from_state='pending' AND e.to_state='canceled' AND e.details->>'reason'='schedule_changed') THEN
  RAISE EXCEPTION 'switched schedule stale request not canceled with event';
 END IF;
 IF (SELECT count(*) FROM mirv_agent.requests WHERE agent_id='50000000-0000-4000-8000-000000000104' AND reason='schedule' AND state='pending' AND schedule_id='50000000-0000-4000-8000-000000000200' AND scheduled_for='2026-01-05 10:30:00+00'::timestamptz)<>1 THEN
  RAISE EXCEPTION 'switched schedule fallback request missing';
 END IF;

 SELECT * INTO rq FROM mirv_agent.requests WHERE id='50000000-0000-4000-8000-000000000305';
 IF rq.state<>'pending' OR (SELECT count(*) FROM mirv_agent.requests WHERE agent_id='50000000-0000-4000-8000-000000000105')<>1 THEN
  RAISE EXCEPTION 'current active scheduled request was canceled or duplicated';
 END IF;

 -- Running outdated-rule requests are not safe to cancel; they block new
 -- scheduled inventory until they become terminal.
 SELECT * INTO rq FROM mirv_agent.requests WHERE id='50000000-0000-4000-8000-000000000303';
 IF rq.state<>'running' OR (SELECT count(*) FROM mirv_agent.requests WHERE agent_id='50000000-0000-4000-8000-000000000103')<>1 THEN
  RAISE EXCEPTION 'running request canceled or bypassed';
 END IF;
 created:=mirv_agent.scheduler_tick('2026-01-05 10:20:00+00'::timestamptz);
 IF created<>0 OR (SELECT state FROM mirv_agent.requests WHERE id='50000000-0000-4000-8000-000000000303')<>'running' THEN
  RAISE EXCEPTION 'running request canceled or bypassed created=%',created;
 END IF;
 UPDATE mirv_agent.requests SET state='succeeded',version=version+1 WHERE id='50000000-0000-4000-8000-000000000303';
 created:=mirv_agent.scheduler_tick('2026-01-05 10:20:00+00'::timestamptz);
 IF created<>1 OR (SELECT count(*) FROM mirv_agent.requests WHERE agent_id='50000000-0000-4000-8000-000000000103' AND reason='schedule' AND state IN ('pending','running'))<>1
  OR NOT EXISTS(SELECT 1 FROM mirv_agent.requests WHERE agent_id='50000000-0000-4000-8000-000000000103' AND reason='schedule' AND state='pending' AND scheduled_for='2026-01-05 10:30:00+00'::timestamptz) THEN
  RAISE EXCEPTION 'terminal request did not release scheduled creation created=%',created;
 END IF;
 IF (SELECT count(*) FROM mirv_agent.requests WHERE id='50000000-0000-4000-8000-000000000303' AND state='succeeded')<>1 THEN
  RAISE EXCEPTION 'terminal request history lost';
 END IF;
 created:=mirv_agent.scheduler_tick('2026-01-05 10:20:00+00'::timestamptz);
 IF created<>0 THEN RAISE EXCEPTION 'repeated tick created %',created; END IF;

 SELECT count(*) FILTER (WHERE c.state IN ('pending','running')),
  count(*) FILTER (WHERE c.state='canceled' AND c.reason='schedule' AND c.scheduled_for='2026-01-05 09:30:00+00'::timestamptz)
  INTO active_fleet,old_canceled
 FROM mirv_agent.requests c JOIN mirv_agent.agents a ON a.id=c.agent_id
 WHERE a.org_id='50000000-0000-4000-8000-000000000096' AND a.hostname LIKE 'fleet-%';
 IF active_fleet<>100 OR old_canceled<>150 THEN
  RAISE EXCEPTION 'fleet active=% old_canceled=%',active_fleet,old_canceled;
 END IF;
 SELECT count(*) INTO history FROM mirv_agent.requests c JOIN mirv_agent.agents a ON a.id=c.agent_id
 WHERE a.org_id='50000000-0000-4000-8000-000000000096' AND a.hostname LIKE 'fleet-%'
  AND c.created_at<'2026-01-01 00:00:00+00'::timestamptz;
 IF history<>3000 THEN RAISE EXCEPTION 'fleet history=%',history; END IF;
 SELECT count(*) INTO events FROM mirv_agent.request_events e JOIN mirv_agent.agents a ON a.id=e.agent_id
 WHERE a.org_id='50000000-0000-4000-8000-000000000096' AND a.hostname LIKE 'fleet-%'
  AND e.from_state='pending' AND e.to_state='canceled' AND e.actor_type='system' AND e.details->>'reason'='schedule_changed';
 IF events<>150 THEN RAISE EXCEPTION 'fleet stale cancel events=%',events; END IF;
 SELECT count(*) INTO disabled_active FROM mirv_agent.requests c JOIN mirv_agent.agents a ON a.id=c.agent_id
 WHERE a.org_id='50000000-0000-4000-8000-000000000096' AND a.hostname LIKE 'fleet-%'
  AND (split_part(a.hostname,'-',2))::integer%3=0 AND c.state IN ('pending','running');
 SELECT count(*) INTO time_active FROM mirv_agent.requests c JOIN mirv_agent.agents a ON a.id=c.agent_id
 WHERE a.org_id='50000000-0000-4000-8000-000000000096' AND a.hostname LIKE 'fleet-%'
  AND (split_part(a.hostname,'-',2))::integer%3<>0 AND (split_part(a.hostname,'-',2))::integer%7=0
  AND c.state IN ('pending','running') AND c.scheduled_for='2026-01-05 10:45:00+00'::timestamptz;
 SELECT count(*) INTO group_active FROM mirv_agent.requests c JOIN mirv_agent.agents a ON a.id=c.agent_id
 WHERE a.org_id='50000000-0000-4000-8000-000000000096' AND a.hostname LIKE 'fleet-%'
  AND (split_part(a.hostname,'-',2))::integer%3<>0 AND (split_part(a.hostname,'-',2))::integer%7<>0
  AND (split_part(a.hostname,'-',2))::integer%5=0
  AND c.state IN ('pending','running') AND c.scheduled_for='2026-01-05 11:00:00+00'::timestamptz
  AND c.schedule_id='50000000-0000-4000-8000-000000000210';
 SELECT count(*) INTO org_active FROM mirv_agent.requests c JOIN mirv_agent.agents a ON a.id=c.agent_id
 WHERE a.org_id='50000000-0000-4000-8000-000000000096' AND a.hostname LIKE 'fleet-%'
  AND (split_part(a.hostname,'-',2))::integer%3<>0 AND (split_part(a.hostname,'-',2))::integer%7<>0
  AND (split_part(a.hostname,'-',2))::integer%5<>0
  AND c.state IN ('pending','running') AND c.scheduled_for='2026-01-05 10:30:00+00'::timestamptz
  AND c.schedule_id='50000000-0000-4000-8000-000000000200';
 IF disabled_active<>0 OR time_active<>14 OR group_active<>17 OR org_active<>69 THEN
  RAISE EXCEPTION 'fleet mixed schedules disabled=% time=% group=% org=%',disabled_active,time_active,group_active,org_active;
 END IF;
END $$;
ROLLBACK;
SQL
echo 'PASS: effective schedule change cancels only stale pending scheduled requests with events, blocks unsafe states, preserves manual and bounds mixed fleet history'
# Request lifecycle, coalescing, result idempotency, server cancellation,
# update idempotency after running, and artifact authorization (TMS #230).
owner_sql <<'SQL'
BEGIN;
INSERT INTO mirv.users(id,username,display_name) VALUES
 ('10000000-0000-4000-8000-000000000095','req-user','Req User');
INSERT INTO mirv_auth.credentials(user_id,password_hash,instance_admin) VALUES
 ('10000000-0000-4000-8000-000000000095','unused',false);
INSERT INTO mirv.organizations(id,name) VALUES
 ('50000000-0000-4000-8000-000000000095','Request Lifecycle');
INSERT INTO mirv.memberships(org_id,user_id,role) VALUES
 ('50000000-0000-4000-8000-000000000095','10000000-0000-4000-8000-000000000095','owner');
INSERT INTO mirv_auth.sessions(token_hash,user_id,expires_at) VALUES
 (sha256(convert_to('req-token','UTF8')),'10000000-0000-4000-8000-000000000095',now()+interval '1 hour');
INSERT INTO mirv_agent.agents(id,org_id,hostname,os,arch,agent_version,capabilities,enrolled_at) VALUES
 ('50000000-0000-4000-8000-000000000195','50000000-0000-4000-8000-000000000095','req-agent','linux','amd64','1.0.0','["self_update_v1"]'::jsonb,now());
INSERT INTO mirv_agent.agent_credentials(org_id,agent_id,digest,state) VALUES
 ('50000000-0000-4000-8000-000000000095','50000000-0000-4000-8000-000000000195',sha256(convert_to('req-cred','UTF8')),'active');
INSERT INTO mirv_agent.artifact_releases(version,artifact,os,arch,sha256,size_bytes,min_version,manifest_sha256,published_at) VALUES
 ('9.9.9','mirv-agent-linux-amd64','linux','amd64',sha256(convert_to('artifact','UTF8')),123,'0.1.0',sha256(convert_to('manifest','UTF8')),'2026-01-01 00:00:00+00');
DO $$
DECLARE
 tok bytea:=sha256(convert_to('req-token','UTF8'));
 cred bytea:=sha256(convert_to('req-cred','UTF8'));
 org uuid:='50000000-0000-4000-8000-000000000095';
 agent uuid:='50000000-0000-4000-8000-000000000195';
 rid1 uuid; rid2 uuid; rid3 uuid; cid uuid; upid uuid; upid2 uuid; upid3 uuid; upid4 uuid; sample1 uuid:=gen_random_uuid();
 out jsonb; cfg jsonb; up_payload jsonb;
BEGIN
 -- Multiple pending inventory requests coalesce to the latest pending one.
 rid1:=mirv_agent.new_request(org,agent,'inventory','schedule','{}'::jsonb,NULL,NULL,NULL,now()+interval '1 day');
 rid2:=mirv_agent.new_request(org,agent,'inventory','manual','{}'::jsonb,NULL,NULL,NULL,NULL);
 IF (SELECT state FROM mirv_agent.requests WHERE id=rid1)<>'canceled'
  OR NOT EXISTS(SELECT 1 FROM mirv_agent.request_events WHERE request_id=rid1 AND to_state='canceled' AND details->>'reason'='coalesced')
 THEN RAISE EXCEPTION 'pending request coalescing failed'; END IF;
 rid3:=mirv_agent.new_request(org,agent,'inventory','manual','{}'::jsonb,NULL,NULL,NULL,NULL);
 IF (SELECT state FROM mirv_agent.requests WHERE id=rid2)<>'canceled'
  OR (SELECT state FROM mirv_agent.requests WHERE id=rid3)<>'pending' THEN RAISE EXCEPTION 'latest pending request not kept'; END IF;
 BEGIN
  PERFORM mirv_agent.request_result(cred,rid3,'succeeded',jsonb_build_object('sample_id',sample1,'snapshot_status','accepted'),NULL,NULL);
  RAISE EXCEPTION 'pending request accepted result';
 EXCEPTION WHEN SQLSTATE 'M0014' THEN NULL; END;
 -- Poll returns authorized config/requests and marks eligible pending running.
 cfg:=mirv_agent.agent_config(cred,0);
 IF cfg IS NULL OR (cfg->>'config_revision')::int<>1
  OR cfg ? 'commands' OR cfg ? 'lease_token' OR cfg ? 'update'
  OR (cfg->'limits' ? 'queue_bytes') OR NOT (cfg->'limits' ? 'result_bytes')
  OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(cfg->'requests') r WHERE (r->>'request_id')::uuid=rid3 AND r->>'kind'='inventory')
 THEN RAISE EXCEPTION 'agent config request contract invalid: %',cfg; END IF;
 IF (SELECT state FROM mirv_agent.requests WHERE id=rid3)<>'running' THEN RAISE EXCEPTION 'poll did not mark request running'; END IF;
 -- Running requests are re-returned until result even when since matches.
 cfg:=mirv_agent.agent_config(cred,1);
 IF cfg IS NULL OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(cfg->'requests') r WHERE (r->>'request_id')::uuid=rid3)
 THEN RAISE EXCEPTION 'running request not re-returned'; END IF;
 -- A request arriving while the previous same-kind request is running must
 -- not be lost when the previous request reports its result.
 out:=mirv_agent.request_create(tok,agent,'inventory','manual','{}'::jsonb,'rc-during');
 cid:=(out->>'request_id')::uuid;
 IF (SELECT state FROM mirv_agent.requests WHERE id=rid3)<>'running'
  OR (SELECT state FROM mirv_agent.requests WHERE id=cid)<>'pending'
 THEN RAISE EXCEPTION 'running request disturbed by new pending request'; END IF;
 out:=mirv_agent.request_result(cred,rid3,'succeeded',jsonb_build_object('sample_id',sample1,'snapshot_status','accepted'),NULL,NULL);
 IF out->>'state'<>'succeeded' OR out->>'request_id'<>rid3::text OR (out->>'replayed')::boolean IS DISTINCT FROM false
 THEN RAISE EXCEPTION 'result response %',out; END IF;
 out:=mirv_agent.request_result(cred,rid3,'succeeded',jsonb_build_object('sample_id',sample1,'snapshot_status','accepted'),NULL,NULL);
 IF out->>'state'<>'succeeded' OR (out->>'replayed')::boolean IS DISTINCT FROM true
 THEN RAISE EXCEPTION 'result replay %',out; END IF;
 BEGIN
  PERFORM mirv_agent.request_result(cred,rid3,'succeeded',jsonb_build_object('sample_id',gen_random_uuid(),'snapshot_status','accepted'),NULL,NULL);
  RAISE EXCEPTION 'conflicting result accepted';
 EXCEPTION WHEN SQLSTATE 'M0035' THEN NULL; END;
 IF NOT EXISTS(SELECT 1 FROM mirv_agent.request_events WHERE request_id=rid3 AND from_state IS NULL AND to_state='pending')
  OR NOT EXISTS(SELECT 1 FROM mirv_agent.request_events WHERE request_id=rid3 AND from_state='pending' AND to_state='running')
  OR NOT EXISTS(SELECT 1 FROM mirv_agent.request_events WHERE request_id=rid3 AND from_state='running' AND to_state='succeeded')
 THEN RAISE EXCEPTION 'request lifecycle events missing'; END IF;
 IF (SELECT state FROM mirv_agent.requests WHERE id=cid)<>'pending'
 THEN RAISE EXCEPTION 'request arriving during running inventory was lost'; END IF;
 cfg:=mirv_agent.agent_config(cred,1);
 IF cfg IS NULL OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(cfg->'requests') r WHERE (r->>'request_id')::uuid=cid AND r->>'kind'='inventory')
 THEN RAISE EXCEPTION 'request arriving during running inventory not delivered'; END IF;
 out:=mirv_agent.request_cancel(tok,cid,'cancel-during');
 IF out->>'state'<>'canceled' THEN RAISE EXCEPTION 'during-request cancel failed'; END IF;
 IF mirv_agent.agent_config(cred,1) IS NOT NULL THEN RAISE EXCEPTION 'empty unchanged config was not 304'; END IF;
 -- Server-canceled running request ignores late agent result as replay.
 out:=mirv_agent.request_create(tok,agent,'config','manual','{}'::jsonb,'rc-config');
 cid:=(out->>'request_id')::uuid;
 BEGIN
  PERFORM mirv_agent.request_result(cred,cid,'succeeded','{"config_revision":1}'::jsonb,NULL,NULL);
  RAISE EXCEPTION 'pending config result accepted';
 EXCEPTION WHEN SQLSTATE 'M0014' THEN NULL; END;
 cfg:=mirv_agent.agent_config(cred,1);
 IF cfg IS NULL OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(cfg->'requests') r WHERE (r->>'request_id')::uuid=cid)
 THEN RAISE EXCEPTION 'config request not delivered'; END IF;
 out:=mirv_agent.request_cancel(tok,cid,'cancel-config');
 IF out->>'state'<>'canceled' THEN RAISE EXCEPTION 'cancel response %',out; END IF;
 out:=mirv_agent.request_result(cred,cid,'succeeded','{"config_revision":1}'::jsonb,NULL,NULL);
 IF out->>'state'<>'canceled' OR (out->>'replayed')::boolean IS DISTINCT FROM true
  OR EXISTS(SELECT 1 FROM mirv_agent.requests WHERE id=cid AND (state<>'canceled' OR result IS NOT NULL))
 THEN RAISE EXCEPTION 'server canceled request did not ignore late result: %',out; END IF;
 IF mirv_agent.agent_config(cred,1) IS NOT NULL THEN RAISE EXCEPTION 'canceled request was returned by poll'; END IF;
 -- Update request idempotency retry must replay after the update became running.
 up_payload:=jsonb_build_object('version','9.9.9','artifact','mirv-agent-linux-amd64','os','linux','arch','amd64',
  'sha256',encode(sha256(convert_to('artifact','UTF8')),'hex'),'size',123,'min_version','0.1.0');
 out:=mirv_agent.request_create(tok,agent,'update','manual',up_payload,'upd-create');
 upid:=(out->>'request_id')::uuid;
 cfg:=mirv_agent.agent_config(cred,1);
 IF cfg IS NULL OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(cfg->'requests') r WHERE (r->>'request_id')::uuid=upid AND r->>'kind'='update')
 THEN RAISE EXCEPTION 'update request not delivered'; END IF;
 out:=mirv_agent.request_create(tok,agent,'update','manual',up_payload,'upd-create');
 IF out->>'request_id'<>upid::text OR out->>'state'<>'pending'
 THEN RAISE EXCEPTION 'update idempotent retry did not replay: %',out; END IF;
 BEGIN
  PERFORM mirv_agent.request_create(tok,agent,'update','manual',up_payload,'upd-second');
  RAISE EXCEPTION 'second running update accepted';
 EXCEPTION WHEN SQLSTATE 'M0014' THEN NULL; END;
 out:=mirv_agent.artifact_for_update(cred,upid,'mirv-agent-linux-amd64');
 IF out->>'version'<>'9.9.9' THEN RAISE EXCEPTION 'update artifact response %',out; END IF;
 BEGIN
  PERFORM mirv_agent.artifact_for_update(cred,upid,'wrong-artifact');
  RAISE EXCEPTION 'wrong update artifact accepted';
 EXCEPTION WHEN SQLSTATE 'M0010' THEN NULL; END;
 out:=mirv_agent.request_cancel(tok,upid,'cancel-upd');
 IF out->>'state'<>'canceled' THEN RAISE EXCEPTION 'update cancel response %',out; END IF;
 BEGIN
  PERFORM mirv_agent.artifact_for_update(cred,upid,'mirv-agent-linux-amd64');
  RAISE EXCEPTION 'canceled update artifact accepted';
 EXCEPTION WHEN SQLSTATE 'M0015' THEN NULL; END;
 IF mirv_agent.agent_config(cred,1) IS NOT NULL THEN RAISE EXCEPTION 'poll returned no requests after cancellation'; END IF;
 -- Server verifies the actual reported version against the update target
 -- before recognizing success, regardless of a formal succeeded result.
 out:=mirv_agent.request_create(tok,agent,'update','manual',up_payload,'upd-mismatch');
 upid2:=(out->>'request_id')::uuid;
 cfg:=mirv_agent.agent_config(cred,1);
 IF cfg IS NULL OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(cfg->'requests') r WHERE (r->>'request_id')::uuid=upid2 AND r->>'kind'='update')
 THEN RAISE EXCEPTION 'mismatched update request not delivered'; END IF;
 out:=mirv_agent.request_result(cred,upid2,'succeeded',jsonb_build_object('version','9.9.8','outcome','succeeded'),NULL,NULL);
 IF out->>'state'<>'failed' OR (out->>'replayed')::boolean IS DISTINCT FROM false
  OR NOT EXISTS(SELECT 1 FROM mirv_agent.requests WHERE id=upid2 AND state='failed' AND error_code='version_mismatch' AND result->>'version'='9.9.8')
 THEN RAISE EXCEPTION 'version mismatch recognized as success: %',out; END IF;
 out:=mirv_agent.request_result(cred,upid2,'succeeded',jsonb_build_object('version','9.9.8','outcome','succeeded'),NULL,NULL);
 IF out->>'state'<>'failed' OR (out->>'replayed')::boolean IS DISTINCT FROM true
 THEN RAISE EXCEPTION 'version mismatch replay failed: %',out; END IF;
 -- Mismatch is terminal failed (no automatic loop), so a fresh request can retry.
 out:=mirv_agent.request_create(tok,agent,'update','manual',up_payload,'upd-after-mismatch');
 upid3:=(out->>'request_id')::uuid;
 IF out->>'state'<>'pending' OR upid3=upid2 THEN RAISE EXCEPTION 'retry after mismatch rejected: %',out; END IF;
 cfg:=mirv_agent.agent_config(cred,1);
 IF cfg IS NULL OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(cfg->'requests') r WHERE (r->>'request_id')::uuid=upid3 AND r->>'kind'='update')
 THEN RAISE EXCEPTION 'retry update request not delivered'; END IF;
 out:=mirv_agent.request_result(cred,upid3,'succeeded',jsonb_build_object('version','9.9.9','outcome','succeeded'),NULL,NULL);
 IF out->>'state'<>'succeeded' OR NOT EXISTS(SELECT 1 FROM mirv_agent.requests WHERE id=upid3 AND state='succeeded' AND result->>'version'='9.9.9')
 THEN RAISE EXCEPTION 'matching update success rejected: %',out; END IF;
 -- A formal succeeded result with outcome failed is not request success.
 out:=mirv_agent.request_create(tok,agent,'update','manual',up_payload,'upd-outcome-failed');
 upid4:=(out->>'request_id')::uuid;
 cfg:=mirv_agent.agent_config(cred,1);
 IF cfg IS NULL OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(cfg->'requests') r WHERE (r->>'request_id')::uuid=upid4 AND r->>'kind'='update')
 THEN RAISE EXCEPTION 'failed-outcome update request not delivered'; END IF;
 out:=mirv_agent.request_result(cred,upid4,'succeeded',jsonb_build_object('version','9.9.9','outcome','failed','detail_code','checksum_mismatch'),NULL,NULL);
 IF out->>'state'<>'failed'
  OR NOT EXISTS(SELECT 1 FROM mirv_agent.requests WHERE id=upid4 AND state='failed' AND error_code='checksum_mismatch')
 THEN RAISE EXCEPTION 'failed update outcome recognized as success: %',out; END IF;
 IF mirv_agent.agent_config(cred,1) IS NOT NULL THEN RAISE EXCEPTION 'terminal update returned by poll'; END IF;
END $$;
ROLLBACK;
SQL
echo 'PASS: request coalescing, poll/result idempotency, server cancellation, update replay, target version verification and artifact authorization'
# Final schema has no command/lease/journal leftovers and keeps result_bytes.
test "$(owner_sql -c "SELECT (to_regclass('mirv_agent.commands') IS NULL AND to_regclass('mirv_agent.command_events') IS NULL)")" = t
test "$(owner_sql -c "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='mirv_agent' AND p.proname LIKE 'command%'")" = 0
test "$(owner_sql -c "SELECT (pg_get_functiondef('mirv_agent.agent_config(bytea,integer)'::regprocedure) NOT LIKE '%queue_bytes%' AND pg_get_functiondef('mirv_agent.agent_config(bytea,integer)'::regprocedure) NOT LIKE '%lease%' AND pg_get_functiondef('mirv_agent.agent_config(bytea,integer)'::regprocedure) NOT LIKE '%mirv_agent.commands%')")" = t
test "$(owner_sql -c "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('mirv','mirv_auth','mirv_kb','mirv_dir','mirv_vault','mirv_inv','mirv_agent') AND p.prosecdef AND (p.prosrc ~ '\\mmirv_agent\\.commands\\M' OR p.prosrc ~ '\\mcommand_events\\M' OR p.prosrc ~ '\\mcommand_json\\M')")" = 0
echo 'PASS: command queue and lease contracts removed from final schema'

# Keyless challenge atomicity, pending TTL cleanup and queue cap checks.
ENROLL_TEST_ORIGIN='https://enroll-test.invalid'
owner_sql <<SQL
DELETE FROM mirv_agent.enroll_challenges WHERE origin='$ENROLL_TEST_ORIGIN';
DELETE FROM mirv_agent.enrollments WHERE hostname LIKE 'schema-enroll-%' OR hostname LIKE 'schema-cap-%';
INSERT INTO mirv_agent.enroll_challenges(identity_digest,challenge_digest,origin,expires_at,created_at)
VALUES (sha256(decode(repeat('11',32),'hex')),decode(repeat('21',32),'hex'),'$ENROLL_TEST_ORIGIN',clock_timestamp()-interval '1 second',clock_timestamp()-interval '2 minutes');
SQL
EXPIRED_CHALLENGE_SQL="SELECT mirv_agent.enroll_keyless(sha256(decode(repeat('11',32),'hex')),decode(repeat('11',32),'hex'),'schema-enroll-expired','linux','amd64','0.5.2','[\"snapshot_v1\"]'::jsonb,decode(repeat('31',32),'hex'),decode(repeat('21',32),'hex'),'$ENROLL_TEST_ORIGIN')"
if runtime_sql -c "$EXPIRED_CHALLENGE_SQL" >/dev/null 2>&1; then echo 'Expired challenge accepted' >&2; exit 1; fi
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.enrollments WHERE hostname='schema-enroll-expired'")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.enroll_challenges WHERE challenge_digest=decode(repeat('21',32),'hex') AND used_at IS NULL")" = 1
# A valid challenge is single-use even through direct SQL replay.
owner_sql -c "INSERT INTO mirv_agent.enroll_challenges(identity_digest,challenge_digest,origin,expires_at) VALUES (sha256(decode(repeat('12',32),'hex')),decode(repeat('22',32),'hex'),'$ENROLL_TEST_ORIGIN',clock_timestamp()+interval '2 minutes')"
VALID_CHALLENGE_SQL="SELECT mirv_agent.enroll_keyless(sha256(decode(repeat('12',32),'hex')),decode(repeat('12',32),'hex'),'schema-enroll-valid','linux','amd64','0.5.2','[\"snapshot_v1\"]'::jsonb,decode(repeat('32',32),'hex'),decode(repeat('22',32),'hex'),'$ENROLL_TEST_ORIGIN')"
test "$(runtime_sql -c "$VALID_CHALLENGE_SQL" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')" = pending
if runtime_sql -c "$VALID_CHALLENGE_SQL" >/dev/null 2>&1; then echo 'Replayed challenge accepted' >&2; exit 1; fi
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.enrollments WHERE hostname='schema-enroll-valid' AND status='pending'")" = 1
# Stale pending entries expire after 24h; rejected and approved records are retained.
owner_sql <<SQL
INSERT INTO mirv_agent.enrollments(identity_digest,public_key,hostname,os,arch,agent_version,capabilities,status,org_id,agent_id,decided_by,decided_at,last_request_at,updated_at,created_at)
VALUES
 (sha256(decode(repeat('13',32),'hex')),decode(repeat('13',32),'hex'),'schema-enroll-stale','linux','amd64','0.5.2','["snapshot_v1"]'::jsonb,'pending',NULL,NULL,NULL,NULL,clock_timestamp()-interval '25 hours',clock_timestamp()-interval '25 hours',clock_timestamp()-interval '25 hours'),
 (sha256(decode(repeat('14',32),'hex')),decode(repeat('14',32),'hex'),'schema-enroll-rejected','linux','amd64','0.5.2','["snapshot_v1"]'::jsonb,'rejected',NULL,NULL,'10000000-0000-4000-8000-000000000001',clock_timestamp()-interval '24 hours',clock_timestamp()-interval '25 hours',clock_timestamp()-interval '25 hours',clock_timestamp()-interval '25 hours'),
 (sha256(decode(repeat('15',32),'hex')),decode(repeat('15',32),'hex'),'schema-enroll-approved','linux','amd64','0.5.2','["snapshot_v1"]'::jsonb,'approved','40000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000002','10000000-0000-4000-8000-000000000001',clock_timestamp()-interval '24 hours',clock_timestamp()-interval '25 hours',clock_timestamp()-interval '25 hours',clock_timestamp()-interval '25 hours');
SQL
test "$(owner_sql -c "SELECT (mirv_agent.enroll_cleanup()->>'pending_deleted')::int >= 1")" = t
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.enrollments WHERE hostname='schema-enroll-stale'")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.enrollments WHERE hostname='schema-enroll-approved' AND status='approved'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.enrollments WHERE hostname='schema-enroll-rejected' AND status='rejected'")" = 1
test "$(runtime_sql -c "SELECT (mirv_agent.enroll_cleanup()->>'pending_deleted')::int")" = 0
# Expired pending identity can reappear with a fresh challenge; rejected identity cannot.
owner_sql -c "INSERT INTO mirv_agent.enroll_challenges(identity_digest,challenge_digest,origin,expires_at) VALUES (sha256(decode(repeat('13',32),'hex')),decode(repeat('23',32),'hex'),'$ENROLL_TEST_ORIGIN',clock_timestamp()+interval '2 minutes')"
STALE_RETRY_SQL="SELECT mirv_agent.enroll_keyless(sha256(decode(repeat('13',32),'hex')),decode(repeat('13',32),'hex'),'schema-enroll-stale','linux','amd64','0.5.2','[\"snapshot_v1\"]'::jsonb,decode(repeat('33',32),'hex'),decode(repeat('23',32),'hex'),'$ENROLL_TEST_ORIGIN')"
test "$(runtime_sql -c "$STALE_RETRY_SQL" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')" = pending
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.enrollments WHERE hostname='schema-enroll-stale' AND status='pending'")" = 1
owner_sql -c "INSERT INTO mirv_agent.enroll_challenges(identity_digest,challenge_digest,origin,expires_at) VALUES (sha256(decode(repeat('14',32),'hex')),decode(repeat('24',32),'hex'),'$ENROLL_TEST_ORIGIN',clock_timestamp()+interval '2 minutes')"
REJECTED_RETRY_SQL="SELECT mirv_agent.enroll_keyless(sha256(decode(repeat('14',32),'hex')),decode(repeat('14',32),'hex'),'schema-enroll-rejected','linux','amd64','0.5.2','[\"snapshot_v1\"]'::jsonb,decode(repeat('34',32),'hex'),decode(repeat('24',32),'hex'),'$ENROLL_TEST_ORIGIN')"
test "$(runtime_sql -c "$REJECTED_RETRY_SQL" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')" = rejected
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.enrollments WHERE hostname='schema-enroll-rejected' AND status='rejected'")" = 1
# Pending queue cap is enforced atomically under concurrent registration near 500.
owner_sql -c "DELETE FROM mirv_agent.enrollments WHERE hostname LIKE 'schema-enroll-%' OR hostname LIKE 'schema-cap-%'"
owner_sql <<SQL
INSERT INTO mirv_agent.enrollments(identity_digest,public_key,hostname,os,arch,agent_version,capabilities,status,last_request_at,updated_at,created_at)
SELECT sha256(decode(md5('schema-cap-pub-a'||i)||md5('schema-cap-pub-b'||i),'hex')),
 decode(md5('schema-cap-pub-a'||i)||md5('schema-cap-pub-b'||i),'hex'),
 'schema-cap-'||lpad(i::text,3,'0'),'linux','amd64','0.5.2','["snapshot_v1"]'::jsonb,'pending',
 clock_timestamp(),clock_timestamp(),clock_timestamp()
FROM generate_series(1,GREATEST(0,499-(SELECT count(*) FROM mirv_agent.enrollments WHERE status='pending'))) i;
INSERT INTO mirv_agent.enroll_challenges(identity_digest,challenge_digest,origin,expires_at)
VALUES (sha256(decode(repeat('16',32),'hex')),decode(repeat('26',32),'hex'),'$ENROLL_TEST_ORIGIN',clock_timestamp()+interval '2 minutes'),
 (sha256(decode(repeat('17',32),'hex')),decode(repeat('27',32),'hex'),'$ENROLL_TEST_ORIGIN',clock_timestamp()+interval '2 minutes');
SQL
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.enrollments WHERE status='pending'")" = 499
CAP1_SQL="SELECT mirv_agent.enroll_keyless(sha256(decode(repeat('16',32),'hex')),decode(repeat('16',32),'hex'),'schema-enroll-cap-1','linux','amd64','0.5.2','[\"snapshot_v1\"]'::jsonb,decode(repeat('36',32),'hex'),decode(repeat('26',32),'hex'),'$ENROLL_TEST_ORIGIN')"
CAP2_SQL="SELECT mirv_agent.enroll_keyless(sha256(decode(repeat('17',32),'hex')),decode(repeat('17',32),'hex'),'schema-enroll-cap-2','linux','amd64','0.5.2','[\"snapshot_v1\"]'::jsonb,decode(repeat('37',32),'hex'),decode(repeat('27',32),'hex'),'$ENROLL_TEST_ORIGIN')"
cap_out1=$(mktemp); cap_out2=$(mktemp)
runtime_sql -c "$CAP1_SQL" >"$cap_out1" 2>&1 &
cap_pid1=$!
runtime_sql -c "$CAP2_SQL" >"$cap_out2" 2>&1 &
cap_pid2=$!
cap_rc1=0; wait "$cap_pid1" || cap_rc1=$?
cap_rc2=0; wait "$cap_pid2" || cap_rc2=$?
if ! { { [ "$cap_rc1" -eq 0 ] && [ "$cap_rc2" -ne 0 ]; } || { [ "$cap_rc1" -ne 0 ] && [ "$cap_rc2" -eq 0 ]; }; }; then
 echo "Concurrent queue cap result invalid: $cap_rc1/$cap_rc2" >&2; cat "$cap_out1" "$cap_out2" >&2; rm -f "$cap_out1" "$cap_out2"; exit 1
fi
if [ "$cap_rc1" -eq 0 ]; then
 grep -q '"status": "pending"' "$cap_out1" || { cat "$cap_out1" >&2; rm -f "$cap_out1" "$cap_out2"; exit 1; }
 grep -q 'rate limited' "$cap_out2" || { cat "$cap_out2" >&2; rm -f "$cap_out1" "$cap_out2"; exit 1; }
else
 grep -q '"status": "pending"' "$cap_out2" || { cat "$cap_out2" >&2; rm -f "$cap_out1" "$cap_out2"; exit 1; }
 grep -q 'rate limited' "$cap_out1" || { cat "$cap_out1" >&2; rm -f "$cap_out1" "$cap_out2"; exit 1; }
fi
rm -f "$cap_out1" "$cap_out2"
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.enrollments WHERE status='pending'")" = 500
owner_sql -c "DELETE FROM mirv_agent.enrollments WHERE hostname LIKE 'schema-enroll-%' OR hostname LIKE 'schema-cap-%'"
owner_sql -c "DELETE FROM mirv_agent.enroll_challenges WHERE origin='$ENROLL_TEST_ORIGIN'"
# Valid identity quota is consumed only after a fresh unused challenge, and
# replay or concurrent over-limit calls do not consume quota or challenges.
limit_bucket="enroll:identity:$(owner_sql -c "SELECT encode(sha256(decode(repeat('18',32),'hex')),'hex')")"
limit_call() {
 printf "SELECT mirv_agent.enroll_keyless(sha256(decode(repeat('18',32),'hex')),decode(repeat('18',32),'hex'),'schema-enroll-limit','linux','amd64','0.5.2','[\"snapshot_v1\"]'::jsonb,decode(repeat('38',32),'hex'),sha256(convert_to('schema-enroll-limit-%s','UTF8')),'%s');" "$1" "$ENROLL_TEST_ORIGIN"
}
owner_sql <<SQL
DELETE FROM mirv_agent.agent_rate_limits WHERE bucket='$limit_bucket';
INSERT INTO mirv_agent.enroll_challenges(identity_digest,challenge_digest,origin,expires_at)
SELECT sha256(decode(repeat('18',32),'hex')),sha256(convert_to('schema-enroll-limit-'||i,'UTF8')),'$ENROLL_TEST_ORIGIN',clock_timestamp()+interval '2 minutes'
FROM generate_series(1,242) i;
SQL
limit1="$(limit_call 1)"
test "$(runtime_sql -c "$limit1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')" = pending
test "$(owner_sql -c "SELECT attempts FROM mirv_agent.agent_rate_limits WHERE bucket='$limit_bucket'")" = 1
if runtime_sql -c "$limit1" >/dev/null 2>&1; then echo 'Replayed identity challenge accepted' >&2; exit 1; fi
test "$(owner_sql -c "SELECT attempts FROM mirv_agent.agent_rate_limits WHERE bucket='$limit_bucket'")" = 1
limit_batch=$(mktemp)
for i in $(seq 2 239); do limit_call "$i" >> "$limit_batch"; printf '\n' >> "$limit_batch"; done
runtime_sql < "$limit_batch" >/dev/null
rm -f "$limit_batch"
test "$(owner_sql -c "SELECT attempts FROM mirv_agent.agent_rate_limits WHERE bucket='$limit_bucket'")" = 239
limit_out1=$(mktemp); limit_out2=$(mktemp)
runtime_sql -c "$(limit_call 240)" >"$limit_out1" 2>&1 &
limit_pid1=$!
runtime_sql -c "$(limit_call 241)" >"$limit_out2" 2>&1 &
limit_pid2=$!
limit_rc1=0; wait "$limit_pid1" || limit_rc1=$?
limit_rc2=0; wait "$limit_pid2" || limit_rc2=$?
if ! { { [ "$limit_rc1" -eq 0 ] && [ "$limit_rc2" -ne 0 ]; } || { [ "$limit_rc1" -ne 0 ] && [ "$limit_rc2" -eq 0 ]; }; }; then
 echo "Concurrent identity limit result invalid: $limit_rc1/$limit_rc2" >&2; cat "$limit_out1" "$limit_out2" >&2; rm -f "$limit_out1" "$limit_out2"; exit 1
fi
if [ "$limit_rc1" -eq 0 ]; then
 grep -q '"status": "pending"' "$limit_out1" || { cat "$limit_out1" "$limit_out2" >&2; rm -f "$limit_out1" "$limit_out2"; exit 1; }
 grep -q 'rate limited' "$limit_out2" || { cat "$limit_out1" "$limit_out2" >&2; rm -f "$limit_out1" "$limit_out2"; exit 1; }
else
 grep -q '"status": "pending"' "$limit_out2" || { cat "$limit_out1" "$limit_out2" >&2; rm -f "$limit_out1" "$limit_out2"; exit 1; }
 grep -q 'rate limited' "$limit_out1" || { cat "$limit_out1" "$limit_out2" >&2; rm -f "$limit_out1" "$limit_out2"; exit 1; }
fi
rm -f "$limit_out1" "$limit_out2"
test "$(owner_sql -c "SELECT attempts FROM mirv_agent.agent_rate_limits WHERE bucket='$limit_bucket'")" = 240
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.enroll_challenges WHERE challenge_digest IN (sha256(convert_to('schema-enroll-limit-240','UTF8')),sha256(convert_to('schema-enroll-limit-241','UTF8'))) AND used_at IS NOT NULL")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.enroll_challenges WHERE challenge_digest IN (sha256(convert_to('schema-enroll-limit-240','UTF8')),sha256(convert_to('schema-enroll-limit-241','UTF8'))) AND used_at IS NULL")" = 1
if runtime_sql -c "$(limit_call 242)" >/dev/null 2>&1; then echo 'Over-limit identity accepted' >&2; exit 1; fi
test "$(owner_sql -c "SELECT attempts FROM mirv_agent.agent_rate_limits WHERE bucket='$limit_bucket'")" = 240
test "$(owner_sql -c "SELECT used_at IS NULL FROM mirv_agent.enroll_challenges WHERE challenge_digest=sha256(convert_to('schema-enroll-limit-242','UTF8'))")" = t
owner_sql -c "DELETE FROM mirv_agent.enrollments WHERE hostname LIKE 'schema-enroll-%' OR hostname LIKE 'schema-cap-%'"
owner_sql -c "DELETE FROM mirv_agent.enroll_challenges WHERE origin='$ENROLL_TEST_ORIGIN'"
owner_sql -c "DELETE FROM mirv_agent.agent_rate_limits WHERE bucket='$limit_bucket'"
echo 'PASS: keyless challenge single-use/expiry, pending TTL cleanup, atomic queue cap and identity limit'
owner_sql -c "GRANT EXECUTE ON FUNCTION mirv_agent.scheduler_tick(timestamptz) TO mirv_runtime" >/dev/null
