#!/usr/bin/env bash
# Verify migration 051 upgrades a schema-050 database with old signed catalog
# metadata: clears derived catalog rows, drops publisher columns, preserves
# existing agents/credentials/snapshots, accepts unsigned catalog/update
# payloads and rejects legacy key_id/signature update payloads.
set -euo pipefail
cd "$(dirname "$0")/.."
container="mirv-agent-unsigned-upgrade-$$"
password="$(openssl rand -hex 24)"
cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf .work/agent-unsigned-upgrade
}
mkdir -p .work/agent-unsigned-upgrade
trap cleanup EXIT HUP INT TERM
docker run -d --name "$container" \
  -e POSTGRES_PASSWORD="$password" -e POSTGRES_DB=mirv postgres:17-alpine >/dev/null
for _ in $(seq 1 60); do
  if docker exec -e PGPASSWORD="$password" "$container" \
    psql -X -h 127.0.0.1 -U postgres -d mirv -Atc 'SELECT 1' >/dev/null 2>&1; then break; fi
  sleep 0.5
done
docker exec -e PGPASSWORD="$password" "$container" \
  psql -X -h 127.0.0.1 -U postgres -d mirv -Atc 'SELECT 1' >/dev/null
psql_run() { docker exec -i -e PGPASSWORD="$password" "$container" psql -X -q -v ON_ERROR_STOP=1 -U postgres -d mirv "$@"; }
psql_value() { docker exec -i -e PGPASSWORD="$password" "$container" psql -X -Atq -v ON_ERROR_STOP=1 -U postgres -d mirv "$@"; }
psql_run <<'SQL'
CREATE ROLE mirv_runtime LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
SQL
for migration in $(find cmd/mirv/migrations -maxdepth 1 -name '*.sql' | sort | awk -F/ '$NF < "051_agent_unsigned_artifacts.sql"'); do
  psql_run < "$migration"
done
psql_run <<'SQL'
INSERT INTO mirv.users(id,username,display_name) VALUES
 ('10000000-0000-4000-8000-000000000001','alice','Alice');
INSERT INTO mirv_auth.credentials(user_id,password_hash,instance_admin) VALUES
 ('10000000-0000-4000-8000-000000000001','unused',false);
INSERT INTO mirv.organizations(id,name) VALUES
 ('20000000-0000-4000-8000-000000000001','Legacy Agent Org');
INSERT INTO mirv.memberships(org_id,user_id,role) VALUES
 ('20000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001','owner');
INSERT INTO mirv_agent.agents(id,org_id,hostname,os,arch,agent_version,capabilities,enrolled_at) VALUES
 ('30000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','legacy-host','linux','amd64','0.5.0','["self_update_v1"]','2026-01-01 00:00:00+00');
INSERT INTO mirv_agent.agent_credentials(org_id,agent_id,digest,state) VALUES
 ('20000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001',sha256(convert_to('legacy-cred','UTF8')),'active');
INSERT INTO mirv_agent.snapshots(org_id,agent_id,source,sample_id,content_sha256,state_sha256,payload,payload_bytes,uncompressed_bytes,collected_at,agent_version,warnings,errors,summary)
VALUES ('20000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001','agent',gen_random_uuid(),
 sha256(convert_to('legacy-snapshot','UTF8')),sha256(convert_to('legacy-state','UTF8')),'\x00'::bytea,1,1,now(),'0.5.0','[]','[]','{}');
INSERT INTO mirv_agent.artifact_releases(version,artifact,os,arch,sha256,size_bytes,min_version,key_id,signature,manifest_sha256,published_at) VALUES
 ('0.5.0','mirv-agent-linux-amd64','linux','amd64',sha256(convert_to('old-artifact','UTF8')),123,'0.5.0','legacy-key','legacy-signature',sha256(convert_to('old-manifest','UTF8')),'2026-01-01 00:00:00+00');
SQL
psql_run < cmd/mirv/migrations/051_agent_unsigned_artifacts.sql
psql_run <<'SQL'
DO $$
DECLARE out jsonb; payload jsonb; synced integer;
BEGIN
 IF (SELECT count(*) FROM mirv_agent.agents)<>1 OR (SELECT count(*) FROM mirv_agent.agent_credentials)<>1
  OR (SELECT count(*) FROM mirv_agent.snapshots)<>1 THEN
  RAISE EXCEPTION 'existing agent data lost';
 END IF;
 IF (SELECT count(*) FROM mirv_agent.artifact_releases)<>0 THEN
  RAISE EXCEPTION 'old derived artifact rows not cleared';
 END IF;
 IF EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='mirv_agent' AND table_name='artifact_releases' AND column_name IN ('key_id','signature')) THEN
  RAISE EXCEPTION 'publisher signing columns remain';
 END IF;
 synced:=mirv_agent.artifact_sync(sha256(convert_to('unsigned-manifest','UTF8')), jsonb_build_array(jsonb_build_object(
  'version','0.5.0','artifact','mirv-agent-linux-amd64','os','linux','arch','amd64',
  'sha256',encode(sha256(convert_to('new-artifact','UTF8')),'hex'),'size',456,'min_version','0.5.0','published_at','2026-01-02T00:00:00Z')));
 IF synced<>1 THEN RAISE EXCEPTION 'unsigned catalog sync failed'; END IF;
 IF NOT mirv_agent.request_payload_valid('update', jsonb_build_object(
  'version','0.5.0','artifact','mirv-agent-linux-amd64','os','linux','arch','amd64',
  'sha256',encode(sha256(convert_to('new-artifact','UTF8')),'hex'),'size',456,'min_version','0.5.0')) THEN
  RAISE EXCEPTION 'unsigned update payload rejected';
 END IF;
 IF mirv_agent.request_payload_valid('update', jsonb_build_object(
  'version','0.5.0','artifact','mirv-agent-linux-amd64','os','linux','arch','amd64',
  'sha256',encode(sha256(convert_to('new-artifact','UTF8')),'hex'),'size',456,'min_version','0.5.0','key_id','k','signature','s')) THEN
  RAISE EXCEPTION 'legacy signed update payload accepted';
 END IF;
 SELECT mirv_agent.artifact_release_json('0.5.0','mirv-agent-linux-amd64') INTO out;
 IF out ? 'key_id' OR out ? 'signature' OR out->>'sha256'<>encode(sha256(convert_to('new-artifact','UTF8')),'hex') THEN
  RAISE EXCEPTION 'unsigned artifact metadata invalid: %',out;
 END IF;
END $$;
SQL
echo 'PASS: migration 051 preserves agents/credentials/snapshots, clears legacy catalog, syncs unsigned catalog and rejects signed update fields'
