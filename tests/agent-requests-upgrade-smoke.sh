#!/usr/bin/env bash
# Verify migration 042 upgrades a schema-041 database without losing command
# rows or event history, coalesces pending requests per agent/kind, maps old
# states, and removes the old command queue contract.
set -euo pipefail
cd "$(dirname "$0")/.."
container="mirv-agent-upgrade-$$"
password="$(openssl rand -hex 24)"
cleanup() { docker rm -f "$container" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker run -d --name "$container" \
  -e POSTGRES_PASSWORD="$password" -e POSTGRES_DB=mirv postgres:17-alpine >/dev/null
for _ in $(seq 1 60); do
  if docker exec -e PGPASSWORD="$password" "$container" \
    psql -X -h 127.0.0.1 -U postgres -d mirv -Atc 'SELECT 1' >/dev/null 2>&1; then break; fi
  sleep 0.5
done
docker exec -e PGPASSWORD="$password" "$container" \
  psql -X -h 127.0.0.1 -U postgres -d mirv -Atc 'SELECT 1' >/dev/null
psql_run() { docker exec -i -e PGPASSWORD="$password" "$container" psql -X -v ON_ERROR_STOP=1 -q -U postgres -d mirv "$@"; }
psql_run <<'SQL'
CREATE ROLE mirv_runtime LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
SQL
for migration in $(find cmd/mirv/migrations -maxdepth 1 -name '*.sql' | sort | awk -F/ '$NF < "042_agent_requests.sql"'); do
  psql_run < "$migration"
done
psql_run <<'SQL'
INSERT INTO mirv.users(id,username,display_name) VALUES
 ('10000000-0000-4000-8000-000000000001','alice','Alice');
INSERT INTO mirv.organizations(id,name) VALUES
 ('20000000-0000-4000-8000-000000000001','Upgrade Org');
INSERT INTO mirv.memberships(org_id,user_id,role) VALUES
 ('20000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001','owner');
INSERT INTO mirv_agent.agents(id,org_id,hostname,os,arch,agent_version,capabilities,enrolled_at) VALUES
 ('30000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','upgrade-host','linux','amd64','0.5.0','[]','2026-01-01 00:00:00+00'),
 ('30000000-0000-4000-8000-000000000002','20000000-0000-4000-8000-000000000001','other-host','linux','amd64','0.5.0','[]','2026-01-01 00:00:00+00');
-- Two queued inventory commands for the same agent (coalesce to latest),
-- one superseded inventory command, one running diagnostics command, one
-- succeeded update, one queued inventory for another agent, and one
-- cancel_requested delivered config command.
INSERT INTO mirv_agent.commands(id,org_id,agent_id,kind,reason,payload,state,requested_by,created_at,updated_at,result,error_code,error_message,version) VALUES
 ('40000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001','inventory','manual','{}','queued','10000000-0000-4000-8000-000000000001','2026-01-02 00:00:00+00','2026-01-02 00:00:00+00',NULL,NULL,NULL,1),
 ('40000000-0000-4000-8000-000000000002','20000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001','inventory','manual','{}','queued','10000000-0000-4000-8000-000000000001','2026-01-03 00:00:00+00','2026-01-03 00:00:00+00',NULL,NULL,NULL,1),
 ('40000000-0000-4000-8000-000000000003','20000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001','inventory','manual','{}','superseded','10000000-0000-4000-8000-000000000001','2026-01-04 00:00:00+00','2026-01-04 00:00:00+00',NULL,NULL,NULL,2),
 ('40000000-0000-4000-8000-000000000004','20000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001','diagnostics','manual','{"checks":["version"]}','running',NULL,'2026-01-05 00:00:00+00','2026-01-05 00:00:00+00',NULL,NULL,NULL,3),
 ('40000000-0000-4000-8000-000000000005','20000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001','update','manual','{}','succeeded','10000000-0000-4000-8000-000000000001','2026-01-06 00:00:00+00','2026-01-06 00:00:00+00','{"version":"0.5.1"}',NULL,NULL,4),
 ('40000000-0000-4000-8000-000000000006','20000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000002','inventory','manual','{}','queued','10000000-0000-4000-8000-000000000001','2026-01-07 00:00:00+00','2026-01-07 00:00:00+00',NULL,NULL,NULL,1),
 ('40000000-0000-4000-8000-000000000007','20000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001','config','manual','{}','delivered','10000000-0000-4000-8000-000000000001','2026-01-08 00:00:00+00','2026-01-08 00:00:00+00',NULL,NULL,NULL,2);
UPDATE mirv_agent.commands SET cancel_requested=true WHERE id='40000000-0000-4000-8000-000000000007';
INSERT INTO mirv_agent.command_events(id,org_id,agent_id,command_id,from_state,to_state,actor_type,actor_id,details,occurred_at) VALUES
 ('50000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000001',NULL,'queued','user','10000000-0000-4000-8000-000000000001','{}','2026-01-02 00:00:00+00'),
 ('50000000-0000-4000-8000-000000000002','20000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000004','accepted','running','agent','30000000-0000-4000-8000-000000000001','{"progress":{}}','2026-01-05 00:01:00+00'),
 ('50000000-0000-4000-8000-000000000003','20000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000003','queued','superseded','system',NULL,'{}','2026-01-04 00:01:00+00');
SQL
psql_run < cmd/mirv/migrations/042_agent_requests.sql
psql_run <<'SQL'
DO $$
DECLARE n integer; s text; r jsonb;
BEGIN
 IF (SELECT count(*) FROM mirv_agent.requests)<>7 THEN RAISE EXCEPTION 'request row count not preserved'; END IF;
 IF (SELECT count(*) FROM mirv_agent.request_events WHERE id IN ('50000000-0000-4000-8000-000000000001','50000000-0000-4000-8000-000000000002','50000000-0000-4000-8000-000000000003'))<>3 THEN RAISE EXCEPTION 'event rows not preserved'; END IF;
 SELECT state INTO s FROM mirv_agent.requests WHERE id='40000000-0000-4000-8000-000000000001';
 IF s<>'canceled' THEN RAISE EXCEPTION 'older coalesced pending state=%',s; END IF;
 SELECT state INTO s FROM mirv_agent.requests WHERE id='40000000-0000-4000-8000-000000000002';
 IF s<>'pending' THEN RAISE EXCEPTION 'latest pending state=%',s; END IF;
 SELECT state INTO s FROM mirv_agent.requests WHERE id='40000000-0000-4000-8000-000000000003';
 IF s<>'canceled' THEN RAISE EXCEPTION 'superseded state=%',s; END IF;
 SELECT to_state INTO s FROM mirv_agent.request_events WHERE id='50000000-0000-4000-8000-000000000003';
 IF s<>'canceled' THEN RAISE EXCEPTION 'superseded event state=%',s; END IF;
 SELECT state INTO s FROM mirv_agent.requests WHERE id='40000000-0000-4000-8000-000000000004';
 IF s<>'running' THEN RAISE EXCEPTION 'running state=%',s; END IF;
 SELECT state INTO s FROM mirv_agent.requests WHERE id='40000000-0000-4000-8000-000000000005';
 IF s<>'succeeded' THEN RAISE EXCEPTION 'succeeded state=%',s; END IF;
 SELECT result INTO r FROM mirv_agent.requests WHERE id='40000000-0000-4000-8000-000000000005';
 IF r->>'version'<>'0.5.1' THEN RAISE EXCEPTION 'result not preserved'; END IF;
 SELECT state INTO s FROM mirv_agent.requests WHERE id='40000000-0000-4000-8000-000000000006';
 IF s<>'pending' THEN RAISE EXCEPTION 'other agent pending state=%',s; END IF;
 SELECT state INTO s FROM mirv_agent.requests WHERE id='40000000-0000-4000-8000-000000000007';
 IF s<>'canceled' THEN RAISE EXCEPTION 'cancel_requested state=%',s; END IF;
 IF to_regclass('mirv_agent.commands') IS NOT NULL OR to_regclass('mirv_agent.command_events') IS NOT NULL THEN
  RAISE EXCEPTION 'old command tables remain';
 END IF;
 IF EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='mirv_agent' AND p.proname IN ('command_create','command_cancel','command_result','command_ack','command_status','new_command')) THEN
  RAISE EXCEPTION 'old command functions remain';
 END IF;
END $$;
SQL
echo 'PASS: migration 042 preserves command rows/events, coalesces pending and removes old queue contract'
