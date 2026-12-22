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
test "$(owner_sql -c 'SELECT count(*) FROM public.mirv_schema_migrations')" = 41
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
owner_sql -c "INSERT INTO public.mirv_schema_migrations(version,checksum) VALUES(42,'future')"
if "${dc[@]}" run --rm --no-deps migrate; then echo 'Future schema accepted' >&2; exit 1; fi
test "$(curl --silent --output /dev/null --write-out '%{http_code}' "$base/readyz")" = 503
owner_sql -c "DELETE FROM public.mirv_schema_migrations WHERE version=42"
curl --fail --silent "$base/readyz" >/dev/null
echo 'PASS: future schema refused by older binary'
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
# scheduler_tick S1 (TMS #229 no catch-up): p_now=2026-01-01 02:00:00+00.
# No old occurrences are materialized. Each enabled schedule gets exactly
# one future occurrence: org interval (A2) 03:00, group interval (A5) 04:00,
# agent interval (A1) is disabled, daily cron (A3) 12:00, monthly cron (A4)
# 12:00, time schedule (A6) 03:15.
owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-01 02:00:00+00'::timestamptz);"
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands")" = 5
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE scheduled_for <= '2026-01-01 02:00:00+00'::timestamptz")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A1'")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A2'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A5'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A3'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A4'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A6'")" = 1
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.commands WHERE agent_id='$AS_A2'")" = '2026-01-01 03:00:00+00'
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.commands WHERE agent_id='$AS_A5'")" = '2026-01-01 04:00:00+00'
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.commands WHERE agent_id='$AS_A3'")" = '2026-01-01 12:00:00+00'
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.commands WHERE agent_id='$AS_A4'")" = '2026-01-01 12:00:00+00'
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.commands WHERE agent_id='$AS_A6'")" = '2026-01-01 03:15:00+00'
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE expires_at <> deliver_after + interval '2 hours' OR deliver_after <> scheduled_for")" = 0
test "$(owner_sql -c "SELECT count(*) FROM (SELECT DISTINCT agent_id,schedule_id,scheduled_for FROM mirv_agent.commands) d")" = 5
# restart with the same p_now must not duplicate or add further future commands
owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-01 02:00:00+00'::timestamptz);"
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands")" = 5
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.command_events")" = 5
# scheduler_tick S2: p_now=2026-01-05 10:00:00+00 after commands cleared.
# Old missed occurrences are skipped without stopping future ones and without
# creating backlog: A2 2026-01-05 11:00, A5 2026-01-05 12:00, A3
# 2026-01-05 12:00, A4 2026-02-01 12:00, A6 2026-01-06 03:15.
owner_sql <<'SQL'
DELETE FROM mirv_agent.command_events;
DELETE FROM mirv_agent.commands;
SQL
owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 10:00:00+00'::timestamptz);"
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands")" = 5
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE scheduled_for <= '2026-01-05 10:00:00+00'::timestamptz")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A1'")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A2'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A5'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A3'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A4'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A6'")" = 1
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.commands WHERE agent_id='$AS_A2'")" = '2026-01-05 11:00:00+00'
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.commands WHERE agent_id='$AS_A5'")" = '2026-01-05 12:00:00+00'
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.commands WHERE agent_id='$AS_A3'")" = '2026-01-05 12:00:00+00'
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.commands WHERE agent_id='$AS_A4'")" = '2026-02-01 12:00:00+00'
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.commands WHERE agent_id='$AS_A6'")" = '2026-01-06 03:15:00+00'
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE expires_at <> deliver_after + interval '2 hours'")" = 0
test "$(owner_sql -c "SELECT count(*) FROM (SELECT DISTINCT agent_id,schedule_id,scheduled_for FROM mirv_agent.commands) d")" = 5
owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 10:00:00+00'::timestamptz);"
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands")" = 5
# Offline coalescing with a short interval: while the agent is offline the
# queued 11:00 occurrence for A2 stays active until deliver_after+2h=13:00.
# Repeated ticks at 10:30, 11:00, 12:00 and 12:30 must not accumulate a
# backlog of scheduled commands that are overdue but not expired yet.
for tick_at in '2026-01-05 10:30:00+00' '2026-01-05 11:00:00+00' '2026-01-05 12:00:00+00' '2026-01-05 12:30:00+00'; do
  owner_sql -c "SELECT mirv_agent.scheduler_tick('$tick_at'::timestamptz);"
  test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands")" = 5
  test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A2'")" = 1
  test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.commands WHERE agent_id='$AS_A2'")" = '2026-01-05 11:00:00+00'
done
# At 13:00 the queued 11:00 occurrence expires (deliver_after+2h). Exactly
# one future A2 occurrence (14:00) is materialized; missed ones are skipped.
owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 13:00:00+00'::timestamptz);"
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A2'")" = 2
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A2' AND state='expired' AND scheduled_for='2026-01-05 11:00:00+00'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A2' AND state='queued' AND scheduled_for='2026-01-05 14:00:00+00'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A2' AND state IN ('queued','delivered','accepted','running')")" = 1
owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 13:00:00+00'::timestamptz);"
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A2'")" = 2
# At 14:00 the other schedules also expire and move to their next future
# occurrence, while A2 still has its active 14:00 command (coalesced).
owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 14:00:00+00'::timestamptz);"
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A2'")" = 2
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A5' AND scheduled_for='2026-01-05 16:00:00+00'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A3' AND scheduled_for='2026-01-06 12:00:00+00'")" = 1
# Reconnect/executing: while the scheduled 14:00 inventory is running, the
# scheduler must not cancel it or materialize another one.
owner_sql -c "UPDATE mirv_agent.commands SET state='running',version=version+1 WHERE agent_id='$AS_A2' AND scheduled_for='2026-01-05 14:00:00+00'::timestamptz;"
owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 14:00:00+00'::timestamptz);"
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A2'")" = 2
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A2' AND state='running' AND scheduled_for='2026-01-05 14:00:00+00'")" = 1
# Reconnect/complete: the agent finishes that inventory. The next tick
# materializes one following future occurrence (15:00) without a duplicate
# collection or reviving missed occurrences.
owner_sql -c "UPDATE mirv_agent.commands SET state='succeeded',version=version+1 WHERE agent_id='$AS_A2' AND scheduled_for='2026-01-05 14:00:00+00'::timestamptz;"
owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 14:00:00+00'::timestamptz);"
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A2' AND scheduled_for='2026-01-05 15:00:00+00'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A2' AND scheduled_for < '2026-01-05 11:00:00+00'")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A2'")" = 3
owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 14:00:00+00'::timestamptz);"
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A2'")" = 3
# Coalescing never cancels a manual command.
owner_sql -c "INSERT INTO mirv_agent.commands(org_id,agent_id,kind,reason,payload) VALUES ('$AS_ORG','$AS_A2','inventory','manual','{}'::jsonb);"
owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 14:00:00+00'::timestamptz);"
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A2' AND reason='manual' AND state='queued'")" = 1
owner_sql <<'SQL'
DELETE FROM mirv_agent.command_events WHERE command_id IN (SELECT id FROM mirv_agent.commands WHERE reason='manual' AND agent_id='40000000-0000-4000-8000-000000000003');
DELETE FROM mirv_agent.commands WHERE reason='manual' AND agent_id='40000000-0000-4000-8000-000000000003';
SQL
# Jitter remains deterministic per agent/schedule/candidate and coalesced:
# an offline schedule with jitter gets one active command, same deliver_after
# on a repeated materialization, and expiry relative to delivery.
AS_A7='40000000-0000-4000-8000-000000000009'
owner_sql <<SQL
INSERT INTO mirv_agent.agents(id,org_id,hostname,os,arch,agent_version,capabilities,enrolled_at) VALUES
 ('$AS_A7','$AS_ORG','as-a7','linux','amd64','1.0.0','[]'::jsonb,'2026-01-05 00:00:00+00'::timestamptz)
ON CONFLICT (id) DO NOTHING;
INSERT INTO mirv_agent.schedules(scope_type,scope_id,org_id,kind,interval_seconds,timezone,jitter_seconds,enabled) VALUES
 ('agent','$AS_A7','$AS_ORG','interval',3600,'UTC',300,true)
ON CONFLICT DO NOTHING;
SQL
owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 10:00:00+00'::timestamptz);"
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A7'")" = 1
test "$(owner_sql -c "SELECT scheduled_for FROM mirv_agent.commands WHERE agent_id='$AS_A7'")" = '2026-01-05 11:00:00+00'
test "$(owner_sql -c "SELECT (deliver_after >= scheduled_for AND deliver_after <= scheduled_for + interval '5 minutes') FROM mirv_agent.commands WHERE agent_id='$AS_A7'")" = t
test "$(owner_sql -c "SELECT (deliver_after = scheduled_for + make_interval(secs=>(mirv_agent.schedule_jitter(agent_id,schedule_id,'agent',agent_id,scheduled_for,300))::double precision)) FROM mirv_agent.commands WHERE agent_id='$AS_A7'")" = t
test "$(owner_sql -c "SELECT (expires_at = deliver_after + interval '2 hours') FROM mirv_agent.commands WHERE agent_id='$AS_A7'")" = t
jitter_deliver="$(owner_sql -c "SELECT deliver_after FROM mirv_agent.commands WHERE agent_id='$AS_A7'")"
owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 10:00:00+00'::timestamptz);"
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.commands WHERE agent_id='$AS_A7'")" = 1
owner_sql <<SQL
DELETE FROM mirv_agent.command_events WHERE command_id IN (SELECT id FROM mirv_agent.commands WHERE agent_id='$AS_A7');
DELETE FROM mirv_agent.commands WHERE agent_id='$AS_A7';
SQL
owner_sql -c "SELECT mirv_agent.scheduler_tick('2026-01-05 10:00:00+00'::timestamptz);"
test "$(owner_sql -c "SELECT deliver_after FROM mirv_agent.commands WHERE agent_id='$AS_A7'")" = "$jitter_deliver"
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
 SELECT scheduled_for INTO got FROM mirv_agent.commands
  WHERE agent_id='50000000-0000-4000-8000-000000000098';
 IF got<>'2026-03-09 06:30:00+00'::timestamptz THEN RAISE EXCEPTION 'time gap got %',got; END IF;
 UPDATE mirv_agent.commands SET state='expired' WHERE agent_id='50000000-0000-4000-8000-000000000098';
 UPDATE mirv_agent.schedules SET time_of_day='01:30' WHERE scope_type='agent' AND scope_id='50000000-0000-4000-8000-000000000098';
 PERFORM mirv_agent.scheduler_tick('2026-11-01 00:00:00+00'::timestamptz);
 SELECT scheduled_for INTO got FROM mirv_agent.commands WHERE agent_id='50000000-0000-4000-8000-000000000098' AND state='queued';
 IF got<>'2026-11-01 05:30:00+00'::timestamptz THEN RAISE EXCEPTION 'time overlap first got %',got; END IF;
 UPDATE mirv_agent.commands SET state='expired' WHERE agent_id='50000000-0000-4000-8000-000000000098';
 PERFORM mirv_agent.scheduler_tick('2026-11-01 05:30:00+00'::timestamptz);
 SELECT scheduled_for INTO got FROM mirv_agent.commands WHERE agent_id='50000000-0000-4000-8000-000000000098' AND state='queued';
 IF got<>'2026-11-01 06:30:00+00'::timestamptz THEN RAISE EXCEPTION 'time overlap second got %',got; END IF;
 UPDATE mirv_agent.commands SET state='expired' WHERE agent_id='50000000-0000-4000-8000-000000000098';
 PERFORM mirv_agent.scheduler_tick('2026-11-01 06:30:00+00'::timestamptz);
 SELECT scheduled_for INTO got FROM mirv_agent.commands WHERE agent_id='50000000-0000-4000-8000-000000000098' AND state='queued';
 IF got<>'2026-11-02 06:30:00+00'::timestamptz THEN RAISE EXCEPTION 'time overlap next got %',got; END IF;
END $$;
ROLLBACK;
SQL
# Scheduler load regression (TMS #230): a 10k-agent fleet with the default
# fleet-wide time rule previously exceeded the worker's 10s statement timeout
# through per-agent queries and rolled back every tick. Two materializing
# ticks and one expiry/roll-forward tick must finish within 10s with exact
# counts and no duplicates. The transaction is rolled back to keep the fixture
# isolated.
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
 SELECT count(*),min(scheduled_for) INTO active,next_at FROM mirv_agent.commands c
  JOIN mirv_agent.agents a ON a.id=c.agent_id
  WHERE a.org_id='50000000-0000-4000-8000-000000000099' AND c.state IN ('queued','delivered','accepted','running');
 IF created<10000 OR active<>10000 OR next_at<>'2026-01-06 03:00:00+00'::timestamptz THEN
  RAISE EXCEPTION 'load first tick created=% active=% next=%',created,active,next_at;
 END IF;
END $$;
INSERT INTO scheduler_load_ticks(step,tick_created)
 SELECT 'repeat',mirv_agent.scheduler_tick('2026-01-05 14:00:00+00'::timestamptz);
DO $$
DECLARE total integer; created integer;
BEGIN
 SELECT tick_created INTO created FROM scheduler_load_ticks WHERE step='repeat';
 SELECT count(*) INTO total FROM mirv_agent.commands c JOIN mirv_agent.agents a ON a.id=c.agent_id
  WHERE a.org_id='50000000-0000-4000-8000-000000000099';
 IF created<>0 OR total<>10000 THEN RAISE EXCEPTION 'load repeat tick created=% total=%',created,total; END IF;
END $$;
INSERT INTO scheduler_load_ticks(step,tick_created)
 SELECT 'roll',mirv_agent.scheduler_tick('2026-01-06 06:00:00+00'::timestamptz);
DO $$
DECLARE active integer; total integer; expired integer; next_at timestamptz; created integer;
BEGIN
 SELECT tick_created INTO created FROM scheduler_load_ticks WHERE step='roll';
 SELECT count(*) FILTER (WHERE c.state='expired'),count(*) FILTER (WHERE c.state IN ('queued','delivered','accepted','running')),
  min(c.scheduled_for) FILTER (WHERE c.state IN ('queued','delivered','accepted','running'))
  INTO expired,active,next_at
  FROM mirv_agent.commands c JOIN mirv_agent.agents a ON a.id=c.agent_id
  WHERE a.org_id='50000000-0000-4000-8000-000000000099';
 SELECT count(*) INTO total FROM mirv_agent.commands c JOIN mirv_agent.agents a ON a.id=c.agent_id
  WHERE a.org_id='50000000-0000-4000-8000-000000000099';
 IF created<10000 OR expired<>10000 OR active<>10000 OR total<>20000 OR next_at<>'2026-01-07 03:00:00+00'::timestamptz THEN
  RAISE EXCEPTION 'load roll tick created=% expired=% active=% total=% next=%',created,expired,active,total,next_at;
 END IF;
END $$;
ROLLBACK;
SQL
# Scheduler effective-change cleanup regression (TMS #230): under the
# scheduler lock only queued outdated-rule scheduled inventory is canceled with
# events; delivered/accepted/running commands stay intact and block new
# scheduled commands until terminal; manual commands are untouched; mixed
# schedules with accumulated history on a moderate fleet stay bounded.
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
INSERT INTO mirv_agent.commands(id,org_id,agent_id,kind,reason,payload,schedule_id,scheduled_for,deliver_after,expires_at,state,created_at) VALUES
 ('50000000-0000-4000-8000-000000000301','50000000-0000-4000-8000-000000000096','50000000-0000-4000-8000-000000000101','inventory','schedule','{}'::jsonb,'50000000-0000-4000-8000-000000000201','2026-01-05 10:00:00+00','2026-01-05 10:00:00+00','2026-01-05 12:00:00+00','queued','2026-01-05 09:30:00+00'),
 ('50000000-0000-4000-8000-000000000311','50000000-0000-4000-8000-000000000096','50000000-0000-4000-8000-000000000101','inventory','manual','{}'::jsonb,NULL,'2026-01-05 10:00:00+00','2026-01-05 10:00:00+00','2026-01-05 12:00:00+00','queued','2026-01-05 09:40:00+00'),
 ('50000000-0000-4000-8000-000000000302','50000000-0000-4000-8000-000000000096','50000000-0000-4000-8000-000000000102','inventory','schedule','{}'::jsonb,'50000000-0000-4000-8000-000000000202','2026-01-05 10:00:00+00','2026-01-05 10:00:00+00','2026-01-05 12:00:00+00','queued','2026-01-05 09:30:00+00'),
 ('50000000-0000-4000-8000-000000000303','50000000-0000-4000-8000-000000000096','50000000-0000-4000-8000-000000000103','inventory','schedule','{}'::jsonb,'50000000-0000-4000-8000-000000000203','2026-01-05 10:00:00+00','2026-01-05 10:00:00+00','2026-01-05 12:00:00+00','delivered','2026-01-05 09:30:00+00'),
 ('50000000-0000-4000-8000-000000000304','50000000-0000-4000-8000-000000000096','50000000-0000-4000-8000-000000000104','inventory','schedule','{}'::jsonb,'50000000-0000-4000-8000-000000000204','2026-01-05 10:00:00+00','2026-01-05 10:00:00+00','2026-01-05 12:00:00+00','queued','2026-01-05 09:30:00+00'),
 ('50000000-0000-4000-8000-000000000305','50000000-0000-4000-8000-000000000096','50000000-0000-4000-8000-000000000105','inventory','schedule','{}'::jsonb,'50000000-0000-4000-8000-000000000205','2026-01-05 10:00:00+00','2026-01-05 10:00:00+00','2026-01-05 12:00:00+00','queued','2026-01-05 09:30:00+00');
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
INSERT INTO mirv_agent.commands(org_id,agent_id,kind,reason,payload,schedule_id,scheduled_for,deliver_after,expires_at,state,created_at)
SELECT '50000000-0000-4000-8000-000000000096',
 ('50000000-0000-4000-8000-'||lpad((1000+g)::text,12,'0'))::uuid,
 'inventory','schedule','{}'::jsonb,'50000000-0000-4000-8000-000000000200',
 '2026-01-05 09:30:00+00','2026-01-05 09:30:00+00','2026-01-05 11:30:00+00',
 'queued','2026-01-05 08:30:00+00'
FROM generate_series(1,150) g;
INSERT INTO mirv_agent.commands(org_id,agent_id,kind,reason,payload,schedule_id,scheduled_for,deliver_after,expires_at,state,created_at)
SELECT '50000000-0000-4000-8000-000000000096',
 ('50000000-0000-4000-8000-'||lpad((1000+g)::text,12,'0'))::uuid,
 'inventory','schedule','{}'::jsonb,'50000000-0000-4000-8000-000000000200',
 '2025-01-01 00:00:00+00'::timestamptz+make_interval(mins=>g*100+h),
 '2025-01-01 00:00:00+00'::timestamptz+make_interval(mins=>g*100+h),
 '2025-01-01 03:00:00+00'::timestamptz+make_interval(mins=>g*100+h),
 CASE h%4 WHEN 0 THEN 'succeeded' WHEN 1 THEN 'failed' WHEN 2 THEN 'canceled' ELSE 'expired' END,
 '2025-01-01 00:00:00+00'::timestamptz+make_interval(mins=>g*100+h)
FROM generate_series(1,150) g CROSS JOIN generate_series(1,20) h;
DO $$
DECLARE
 created integer;
 cmd record;
 active_fleet integer;
 old_queued integer;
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
 IF created<>102 THEN RAISE EXCEPTION 'change tick created %, want 102',created; END IF;

 SELECT * INTO cmd FROM mirv_agent.commands WHERE id='50000000-0000-4000-8000-000000000301';
 IF cmd.state<>'canceled' THEN RAISE EXCEPTION 'stale A1 command state %',cmd.state; END IF;
 IF NOT EXISTS(SELECT 1 FROM mirv_agent.command_events e WHERE e.command_id=cmd.id AND e.from_state='queued' AND e.to_state='canceled' AND e.actor_type='system' AND e.details->>'reason'='schedule_changed') THEN
  RAISE EXCEPTION 'stale A1 cancellation event missing';
 END IF;
 IF (SELECT count(*) FROM mirv_agent.commands WHERE agent_id='50000000-0000-4000-8000-000000000101' AND reason='schedule' AND state IN ('queued','delivered','accepted','running'))<>1
  OR NOT EXISTS(SELECT 1 FROM mirv_agent.commands WHERE agent_id='50000000-0000-4000-8000-000000000101' AND reason='schedule' AND state='queued' AND schedule_id='50000000-0000-4000-8000-000000000201' AND scheduled_for='2026-01-05 10:30:00+00'::timestamptz) THEN
  RAISE EXCEPTION 'A1 new effective-schedule command missing';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM mirv_agent.commands WHERE id='50000000-0000-4000-8000-000000000311' AND reason='manual' AND state='queued') THEN
  RAISE EXCEPTION 'manual command was canceled or delivered';
 END IF;

 SELECT * INTO cmd FROM mirv_agent.commands WHERE id='50000000-0000-4000-8000-000000000302';
 IF cmd.state<>'canceled' OR NOT EXISTS(SELECT 1 FROM mirv_agent.command_events e WHERE e.command_id=cmd.id AND e.from_state='queued' AND e.to_state='canceled' AND e.details->>'reason'='schedule_changed') THEN
  RAISE EXCEPTION 'disabled schedule stale command not canceled with event';
 END IF;
 IF EXISTS(SELECT 1 FROM mirv_agent.commands WHERE agent_id='50000000-0000-4000-8000-000000000102' AND state IN ('queued','delivered','accepted','running')) THEN
  RAISE EXCEPTION 'disabled schedule materialized an active command';
 END IF;

 SELECT * INTO cmd FROM mirv_agent.commands WHERE id='50000000-0000-4000-8000-000000000304';
 IF cmd.state<>'canceled' OR NOT EXISTS(SELECT 1 FROM mirv_agent.command_events e WHERE e.command_id=cmd.id AND e.from_state='queued' AND e.to_state='canceled' AND e.details->>'reason'='schedule_changed') THEN
  RAISE EXCEPTION 'switched schedule stale command not canceled with event';
 END IF;
 IF (SELECT count(*) FROM mirv_agent.commands WHERE agent_id='50000000-0000-4000-8000-000000000104' AND reason='schedule' AND state='queued' AND schedule_id='50000000-0000-4000-8000-000000000200' AND scheduled_for='2026-01-05 10:30:00+00'::timestamptz)<>1 THEN
  RAISE EXCEPTION 'switched schedule fallback command missing';
 END IF;

 SELECT * INTO cmd FROM mirv_agent.commands WHERE id='50000000-0000-4000-8000-000000000305';
 IF cmd.state<>'queued' OR (SELECT count(*) FROM mirv_agent.commands WHERE agent_id='50000000-0000-4000-8000-000000000105')<>1 THEN
  RAISE EXCEPTION 'current active scheduled command was canceled or duplicated';
 END IF;

 -- Delivered, accepted and running outdated-rule commands are not safe to
 -- cancel; they block new scheduled inventory until they become terminal.
 SELECT * INTO cmd FROM mirv_agent.commands WHERE id='50000000-0000-4000-8000-000000000303';
 IF cmd.state<>'delivered' OR (SELECT count(*) FROM mirv_agent.commands WHERE agent_id='50000000-0000-4000-8000-000000000103')<>1 THEN
  RAISE EXCEPTION 'delivered command canceled or bypassed';
 END IF;
 UPDATE mirv_agent.commands SET state='accepted',version=version+1 WHERE id='50000000-0000-4000-8000-000000000303';
 created:=mirv_agent.scheduler_tick('2026-01-05 10:20:00+00'::timestamptz);
 IF created<>0 OR (SELECT state FROM mirv_agent.commands WHERE id='50000000-0000-4000-8000-000000000303')<>'accepted' THEN
  RAISE EXCEPTION 'accepted command blocked incorrectly created=%',created;
 END IF;
 UPDATE mirv_agent.commands SET state='running',version=version+1 WHERE id='50000000-0000-4000-8000-000000000303';
 created:=mirv_agent.scheduler_tick('2026-01-05 10:20:00+00'::timestamptz);
 IF created<>0 OR (SELECT state FROM mirv_agent.commands WHERE id='50000000-0000-4000-8000-000000000303')<>'running' THEN
  RAISE EXCEPTION 'running command canceled or bypassed created=%',created;
 END IF;
 UPDATE mirv_agent.commands SET state='succeeded',version=version+1 WHERE id='50000000-0000-4000-8000-000000000303';
 created:=mirv_agent.scheduler_tick('2026-01-05 10:20:00+00'::timestamptz);
 IF created<>1 OR (SELECT count(*) FROM mirv_agent.commands WHERE agent_id='50000000-0000-4000-8000-000000000103' AND reason='schedule' AND state IN ('queued','delivered','accepted','running'))<>1
  OR NOT EXISTS(SELECT 1 FROM mirv_agent.commands WHERE agent_id='50000000-0000-4000-8000-000000000103' AND reason='schedule' AND state='queued' AND scheduled_for='2026-01-05 10:30:00+00'::timestamptz) THEN
  RAISE EXCEPTION 'terminal command did not release scheduled creation created=%',created;
 END IF;
 IF (SELECT count(*) FROM mirv_agent.commands WHERE id='50000000-0000-4000-8000-000000000303' AND state='succeeded')<>1 THEN
  RAISE EXCEPTION 'terminal command history lost';
 END IF;
 created:=mirv_agent.scheduler_tick('2026-01-05 10:20:00+00'::timestamptz);
 IF created<>0 THEN RAISE EXCEPTION 'repeated tick created %',created; END IF;

 SELECT count(*) FILTER (WHERE c.state IN ('queued','delivered','accepted','running')),
  count(*) FILTER (WHERE c.state='canceled' AND c.reason='schedule' AND c.scheduled_for='2026-01-05 09:30:00+00'::timestamptz)
  INTO active_fleet,old_queued
 FROM mirv_agent.commands c JOIN mirv_agent.agents a ON a.id=c.agent_id
 WHERE a.org_id='50000000-0000-4000-8000-000000000096' AND a.hostname LIKE 'fleet-%';
 IF active_fleet<>100 OR old_queued<>150 THEN
  RAISE EXCEPTION 'fleet active=% old_canceled=%',active_fleet,old_queued;
 END IF;
 SELECT count(*) INTO history FROM mirv_agent.commands c JOIN mirv_agent.agents a ON a.id=c.agent_id
 WHERE a.org_id='50000000-0000-4000-8000-000000000096' AND a.hostname LIKE 'fleet-%'
  AND c.created_at<'2026-01-01 00:00:00+00'::timestamptz;
 IF history<>3000 THEN RAISE EXCEPTION 'fleet history=%',history; END IF;
 SELECT count(*) INTO events FROM mirv_agent.command_events e JOIN mirv_agent.agents a ON a.id=e.agent_id
 WHERE a.org_id='50000000-0000-4000-8000-000000000096' AND a.hostname LIKE 'fleet-%'
  AND e.from_state='queued' AND e.to_state='canceled' AND e.actor_type='system' AND e.details->>'reason'='schedule_changed';
 IF events<>150 THEN RAISE EXCEPTION 'fleet stale cancel events=%',events; END IF;
 SELECT count(*) INTO disabled_active FROM mirv_agent.commands c JOIN mirv_agent.agents a ON a.id=c.agent_id
 WHERE a.org_id='50000000-0000-4000-8000-000000000096' AND a.hostname LIKE 'fleet-%'
  AND (split_part(a.hostname,'-',2))::integer%3=0 AND c.state IN ('queued','delivered','accepted','running');
 SELECT count(*) INTO time_active FROM mirv_agent.commands c JOIN mirv_agent.agents a ON a.id=c.agent_id
 WHERE a.org_id='50000000-0000-4000-8000-000000000096' AND a.hostname LIKE 'fleet-%'
  AND (split_part(a.hostname,'-',2))::integer%3<>0 AND (split_part(a.hostname,'-',2))::integer%7=0
  AND c.state IN ('queued','delivered','accepted','running') AND c.scheduled_for='2026-01-05 10:45:00+00'::timestamptz;
 SELECT count(*) INTO group_active FROM mirv_agent.commands c JOIN mirv_agent.agents a ON a.id=c.agent_id
 WHERE a.org_id='50000000-0000-4000-8000-000000000096' AND a.hostname LIKE 'fleet-%'
  AND (split_part(a.hostname,'-',2))::integer%3<>0 AND (split_part(a.hostname,'-',2))::integer%7<>0
  AND (split_part(a.hostname,'-',2))::integer%5=0
  AND c.state IN ('queued','delivered','accepted','running') AND c.scheduled_for='2026-01-05 11:00:00+00'::timestamptz
  AND c.schedule_id='50000000-0000-4000-8000-000000000210';
 SELECT count(*) INTO org_active FROM mirv_agent.commands c JOIN mirv_agent.agents a ON a.id=c.agent_id
 WHERE a.org_id='50000000-0000-4000-8000-000000000096' AND a.hostname LIKE 'fleet-%'
  AND (split_part(a.hostname,'-',2))::integer%3<>0 AND (split_part(a.hostname,'-',2))::integer%7<>0
  AND (split_part(a.hostname,'-',2))::integer%5<>0
  AND c.state IN ('queued','delivered','accepted','running') AND c.scheduled_for='2026-01-05 10:30:00+00'::timestamptz
  AND c.schedule_id='50000000-0000-4000-8000-000000000200';
 IF disabled_active<>0 OR time_active<>14 OR group_active<>17 OR org_active<>69 THEN
  RAISE EXCEPTION 'fleet mixed schedules disabled=% time=% group=% org=%',disabled_active,time_active,group_active,org_active;
 END IF;
 IF NOT EXISTS(SELECT 1 FROM mirv_agent.commands WHERE id='50000000-0000-4000-8000-000000000311' AND reason='manual' AND state='queued') THEN
  RAISE EXCEPTION 'manual command was touched during later ticks';
 END IF;
END $$;
ROLLBACK;
SQL
echo 'PASS: effective schedule change cancels only stale queued commands with events, blocks unsafe states, preserves manual and bounds mixed fleet history'
# server contract no longer advertises queue_bytes
test "$(owner_sql -c "SELECT pg_get_functiondef('mirv_agent.agent_config(bytea,integer)'::regprocedure) NOT LIKE '%queue_bytes%'")" = t
echo 'PASS: agent schedule cron/timezone/priority/disabled/scheduler tick without catch-up and coalescing'
# Command lease renewal through the existing accepted/running status call
# (migration 041): only the current lease token of an active accepted/running
# command may renew an elapsed lease, and command_result remains strict until
# renewal. Delivered commands still cannot renew an elapsed lease.
owner_sql <<'SQL'
BEGIN;
INSERT INTO mirv.organizations(id,name) VALUES ('50000000-0000-4000-8000-000000000097','Lease Renewal');
INSERT INTO mirv_agent.agents(id,org_id,hostname,os,arch,agent_version,capabilities,enrolled_at) VALUES
 ('50000000-0000-4000-8000-000000000107','50000000-0000-4000-8000-000000000097','lease-a1','linux','amd64','1.0.0','[]'::jsonb,now());
INSERT INTO mirv_agent.agent_credentials(id,org_id,agent_id,digest,state) VALUES
 ('50000000-0000-4000-8000-000000000117','50000000-0000-4000-8000-000000000097','50000000-0000-4000-8000-000000000107',sha256(convert_to('lease-credential','UTF8')),'active');
INSERT INTO mirv_agent.commands(id,org_id,agent_id,kind,reason,payload,state,lease_token_digest,lease_expires_at,expires_at) VALUES
 ('50000000-0000-4000-8000-000000000501','50000000-0000-4000-8000-000000000097','50000000-0000-4000-8000-000000000107','config','manual','{}'::jsonb,'running',sha256(convert_to('lease-active','UTF8')),now()-interval '1 hour',now()+interval '1 day'),
 ('50000000-0000-4000-8000-000000000502','50000000-0000-4000-8000-000000000097','50000000-0000-4000-8000-000000000107','config','manual','{}'::jsonb,'delivered',sha256(convert_to('lease-delivered','UTF8')),now()-interval '1 hour',now()+interval '1 day'),
 ('50000000-0000-4000-8000-000000000503','50000000-0000-4000-8000-000000000097','50000000-0000-4000-8000-000000000107','config','manual','{}'::jsonb,'running',sha256(convert_to('lease-cancel','UTF8')),now()-interval '1 hour',now()+interval '1 day');
UPDATE mirv_agent.commands SET cancel_requested=true WHERE id='50000000-0000-4000-8000-000000000503';
DO $$
DECLARE renewed timestamptz; out jsonb;
BEGIN
 -- expired running lease cannot post a result before renewal
 BEGIN
  PERFORM mirv_agent.command_result(sha256(convert_to('lease-credential','UTF8')),'50000000-0000-4000-8000-000000000501','lease-active','succeeded','{"config_revision":1}'::jsonb,NULL,NULL);
  RAISE EXCEPTION 'expired result accepted';
 EXCEPTION WHEN SQLSTATE 'M0015' THEN NULL; END;
 -- wrong token, delayed delivered command and cancel-requested command cannot renew
 BEGIN
  PERFORM mirv_agent.command_status(sha256(convert_to('lease-credential','UTF8')),'50000000-0000-4000-8000-000000000501','wrong-token','running',NULL);
  RAISE EXCEPTION 'wrong renewal token accepted';
 EXCEPTION WHEN SQLSTATE 'M0015' THEN NULL; END;
 BEGIN
  PERFORM mirv_agent.command_status(sha256(convert_to('lease-credential','UTF8')),'50000000-0000-4000-8000-000000000502','lease-delivered','running',NULL);
  RAISE EXCEPTION 'delivered expired lease renewed';
 EXCEPTION WHEN SQLSTATE 'M0015' THEN NULL; END;
 BEGIN
  PERFORM mirv_agent.command_status(sha256(convert_to('lease-credential','UTF8')),'50000000-0000-4000-8000-000000000503','lease-cancel','running',NULL);
  RAISE EXCEPTION 'cancel-requested lease renewed';
 EXCEPTION WHEN SQLSTATE 'M0015' THEN NULL; END;
 -- existing running status call renews an accepted/running lease
 out:=mirv_agent.command_status(sha256(convert_to('lease-credential','UTF8')),'50000000-0000-4000-8000-000000000501','lease-active','running',NULL);
 IF out->>'state'<>'running' OR out->>'replayed'<>'false' THEN RAISE EXCEPTION 'renewal response %',out; END IF;
 SELECT lease_expires_at INTO renewed FROM mirv_agent.commands WHERE id='50000000-0000-4000-8000-000000000501';
 IF renewed IS NULL OR renewed<=now()+interval '4 minutes' THEN RAISE EXCEPTION 'lease not renewed: %',renewed; END IF;
 -- terminal result is accepted once and then replayed with the same payload
 out:=mirv_agent.command_result(sha256(convert_to('lease-credential','UTF8')),'50000000-0000-4000-8000-000000000501','lease-active','succeeded','{"config_revision":1}'::jsonb,NULL,NULL);
 IF out->>'replayed'<>'false' THEN RAISE EXCEPTION 'result response %',out; END IF;
 out:=mirv_agent.command_result(sha256(convert_to('lease-credential','UTF8')),'50000000-0000-4000-8000-000000000501','lease-active','succeeded','{"config_revision":1}'::jsonb,NULL,NULL);
 IF out->>'replayed'<>'true' THEN RAISE EXCEPTION 'result replay response %',out; END IF;
END $$;
ROLLBACK;
SQL
echo 'PASS: command lease renewal via existing status supports expired active leases only and preserves strict results'
