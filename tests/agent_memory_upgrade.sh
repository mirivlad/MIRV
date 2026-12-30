#!/usr/bin/env bash
# Sourced by compose-smoke.sh with dc/env ready. Builds a schema-058 database
# with a stored Linux snapshot whose system observation lacks memory facts and
# a memory-module observation with legacy identity, applies migration 059,
# verifies non-destructive facts backfill, slot identity, unchanged-snapshot
# recovery and repeat idempotency.
set -euo pipefail
tmpdb="mirv_memory_upgrade_$$"
admin_psql() {
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
    psql -X -h 127.0.0.1 -U mirv_owner -d postgres -v ON_ERROR_STOP=1 -At "$@"
}
db_psql() {
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
    psql -X -h 127.0.0.1 -U mirv_owner -d "$tmpdb" -v ON_ERROR_STOP=1 -At "$@"
}
runtime_psql() {
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_PASSWORD" db \
    psql -X -h 127.0.0.1 -U mirv_runtime -d "$tmpdb" -v ON_ERROR_STOP=1 -At "$@"
}
admin_psql -c "CREATE DATABASE $tmpdb OWNER mirv_owner" >/dev/null
prev_exit_trap="$(trap -p EXIT || true)"
cleanup_memory_059() { admin_psql -c "DROP DATABASE IF EXISTS $tmpdb WITH (FORCE)" >/dev/null 2>&1 || true; }
trap 'cleanup_memory_059; if [[ -n "$prev_exit_trap" ]]; then eval "$prev_exit_trap"; fi' EXIT
for f in cmd/mirv/migrations/*.sql; do
  case "$f" in
    *059_agent_linux_memory_facts.sql) continue ;;
  esac
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
    psql -X -q -h 127.0.0.1 -U mirv_owner -d "$tmpdb" -v ON_ERROR_STOP=1 < "$f"
done
db_psql <<'SQLMETA' >/dev/null
CREATE TABLE public.mirv_schema_migrations (version integer PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now());
REVOKE ALL ON public.mirv_schema_migrations FROM PUBLIC;
GRANT SELECT ON public.mirv_schema_migrations TO mirv_runtime;
SQLMETA
python3 - > ".work/agent-memory-upgrade-migrations-$$.sql" <<'PYGEN'
from pathlib import Path
import hashlib
for i, path in enumerate(sorted(Path('cmd/mirv/migrations').glob('[0-9][0-9][0-9]_*.sql')), 1):
    if i > 58:
        break
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    print("INSERT INTO public.mirv_schema_migrations(version,checksum) VALUES (%d,'%s');" % (i, digest))
PYGEN
"${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
  psql -X -q -h 127.0.0.1 -U mirv_owner -d "$tmpdb" -v ON_ERROR_STOP=1 < ".work/agent-memory-upgrade-migrations-$$.sql"
rm -f ".work/agent-memory-upgrade-migrations-$$.sql"
test "$(db_psql -c 'SELECT max(version) FROM public.mirv_schema_migrations')" = 58

python3 - > ".work/agent-memory-upgrade-fixture-$$.sql" <<'PYGEN'
import gzip, json
payload = {
    "schema_version": 1,
    "sample_id": "94000000-0000-4000-8000-000000000081",
    "source": "agent",
    "collected_at": "2026-12-30T03:02:00Z",
    "agent_version": "0.5.2",
    "collector_version": "1.0.0",
    "host": {"hostname": "legacy-memory-pc"},
    "sections": {
        "system": {"hostname": "legacy-memory-pc", "os": "Debian GNU/Linux", "arch": "amd64"},
        "memory": {"total_bytes": 32742666240, "modules": [
            {"locator": "DIMM_A1", "bank": "BANK 0", "size_bytes": 17179869184, "type": "DDR5"},
            {"locator": "DIMM_B1", "bank": "BANK 0", "size_bytes": 17179869184, "type": "DDR5"}
        ]}
    },
    "warnings": [], "errors": []
}
gzipped = gzip.compress(json.dumps(payload, separators=(",", ":")).encode(), mtime=0)
print("INSERT INTO mirv.users(id,username,display_name) VALUES ('a8100000-0000-4000-8000-000000000001','legacy-memory-owner','Legacy Memory Owner');")
print("INSERT INTO mirv_auth.credentials(user_id,password_hash) VALUES ('a8100000-0000-4000-8000-000000000001','legacy-memory-fixture-hash');")
print("INSERT INTO mirv.organizations(id,name) VALUES ('b8100000-0000-4000-8000-000000000001','Legacy memory org');")
print("INSERT INTO mirv.memberships(org_id,user_id,role) VALUES ('b8100000-0000-4000-8000-000000000001','a8100000-0000-4000-8000-000000000001','owner');")
print("INSERT INTO mirv_agent.registration_keys(id,org_id,key_kind,label,digest,created_by,used_count) VALUES ('98100000-0000-4000-8000-000000000081','b8100000-0000-4000-8000-000000000001','org','Legacy memory key',decode(repeat('11',32),'hex'),'a8100000-0000-4000-8000-000000000001',1);")
print("INSERT INTO mirv_agent.agents(id,org_id,created_by_key_id,hostname,os,arch,agent_version) VALUES ('91100000-0000-4000-8000-000000000081','b8100000-0000-4000-8000-000000000001','98100000-0000-4000-8000-000000000081','legacy-memory-pc','linux','amd64','0.5.2');")
print("INSERT INTO mirv_agent.agent_credentials(id,org_id,agent_id,digest) VALUES ('92100000-0000-4000-8000-000000000081','b8100000-0000-4000-8000-000000000001','91100000-0000-4000-8000-000000000081',decode(repeat('22',32),'hex'));")
print("INSERT INTO mirv_agent.snapshots(id,org_id,agent_id,source,sample_id,content_sha256,state_sha256,payload,payload_bytes,uncompressed_bytes,collected_at,agent_version,summary) VALUES ('93100000-0000-4000-8000-000000000081','b8100000-0000-4000-8000-000000000001','91100000-0000-4000-8000-000000000081','agent','94100000-0000-4000-8000-000000000081',decode(repeat('33',32),'hex'),decode(repeat('44',32),'hex'),decode('%s','hex'),%d,%d,'2026-12-30T03:02:00Z','0.5.2','{\"host\":{\"hostname\":\"legacy-memory-pc\"}}');" % (gzipped.hex(), len(gzipped), len(json.dumps(payload, separators=(",", ":")).encode())))
print("INSERT INTO mirv_agent.observations(id,org_id,agent_id,snapshot_id,last_snapshot_id,entity_kind,facts,identity_key,match_state,manual_action) VALUES ('f8100000-0000-4000-8000-000000000001','b8100000-0000-4000-8000-000000000001','91100000-0000-4000-8000-000000000081','93100000-0000-4000-8000-000000000081','93100000-0000-4000-8000-000000000081','system','{\"hostname\":\"legacy-memory-pc\",\"os\":\"Debian GNU/Linux\"}','system','unmatched',''),")
print("('f8100000-0000-4000-8000-000000000002','b8100000-0000-4000-8000-000000000001','91100000-0000-4000-8000-000000000081','93100000-0000-4000-8000-000000000081','93100000-0000-4000-8000-000000000081','component','{\"component\":\"memory_module\",\"locator\":\"DIMM_A1\",\"bank\":\"BANK 0\",\"size_bytes\":17179869184,\"type\":\"DDR5\",\"serial_number\":\"LEG-MEM-1\"}','component:serial:LEG-MEM-1','matched','linked');")
print("INSERT INTO mirv_inv.assets(id,org_id,name,kind,component_type,serial_number,manufacturer) VALUES ('e8100000-0000-4000-8000-000000000002','b8100000-0000-4000-8000-000000000001','DIMM A1','component','memory_module','LEG-MEM-1','MemoryVendor');")
print("INSERT INTO mirv_agent.observation_identifiers(observation_id,org_id,kind,value_normalized,strength,source_key) VALUES ('f8100000-0000-4000-8000-000000000002','b8100000-0000-4000-8000-000000000001','serial','LEG-MEM-1','strong','sections.memory.modules.serial_number');")
print("INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence) VALUES ('b8100000-0000-4000-8000-000000000001','f8100000-0000-4000-8000-000000000002','e8100000-0000-4000-8000-000000000002','manual','{\"reason\":\"legacy_memory_link\"}');")
PYGEN
"${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
  psql -X -q -h 127.0.0.1 -U mirv_owner -d "$tmpdb" -v ON_ERROR_STOP=1 < ".work/agent-memory-upgrade-fixture-$$.sql"
rm -f ".work/agent-memory-upgrade-fixture-$$.sql"

# Apply migration 059 through the real migration service.
"${dc[@]}" run --rm --no-deps -e MIRV_DB_NAME="$tmpdb" migrate >/dev/null
test "$(db_psql -c 'SELECT max(version) FROM public.mirv_schema_migrations')" = 59
test "$(db_psql -c "SELECT facts->>'memory_total_bytes'||'|'||(facts->>'memory_modules') FROM mirv_agent.observations WHERE id='f8100000-0000-4000-8000-000000000001'")" = '32742666240|2'
test "$(db_psql -c "SELECT count(*) FROM mirv_agent.snapshots WHERE id='93100000-0000-4000-8000-000000000081'")" = 1
test "$(db_psql -c "SELECT count(*) FROM mirv_agent.observation_assets WHERE observation_id='f8100000-0000-4000-8000-000000000002' AND removed_at IS NULL AND asset_id='e8100000-0000-4000-8000-000000000002'")" = 1
test "$(db_psql -c "SELECT identity_key LIKE 'component:memory:%' FROM mirv_agent.observations WHERE id='f8100000-0000-4000-8000-000000000002'")" = t
test "$(db_psql -c "SELECT has_function_privilege('mirv_runtime','mirv_agent.merge_missing_memory_facts(uuid,uuid,uuid,jsonb)','EXECUTE')")" = f

# Simulate a historical observation whose memory facts are still missing and
# send an unchanged snapshot: facts are filled without new history or links.
db_psql -c "UPDATE mirv_agent.observations SET facts=facts-'memory_total_bytes'-'memory_modules' WHERE id='f8100000-0000-4000-8000-000000000001'" >/dev/null
unchanged="$(runtime_psql -c "SELECT mirv_agent.snapshot_store(decode(repeat('22',32),'hex'),'94200000-0000-4000-8000-000000000081'::uuid,'2026-12-30T04:00:00Z'::timestamptz,'0.5.6','1.0.0',decode(repeat('55',32),'hex'),decode(repeat('44',32),'hex'),convert_to('{}','UTF8'),2,2,'{\"host\":{\"hostname\":\"legacy-memory-pc\"}}'::jsonb,'[{\"kind\":\"system\",\"facts\":{\"hostname\":\"legacy-memory-pc\",\"memory_total_bytes\":32742666240,\"memory_modules\":2},\"identifiers\":[]}]'::jsonb)")"
echo "$unchanged" | grep -Eq '"changed": ?false'
echo "$unchanged" | grep -q '93100000-0000-4000-8000-000000000081'
test "$(db_psql -c "SELECT facts->>'memory_total_bytes'||'|'||(facts->>'memory_modules') FROM mirv_agent.observations WHERE id='f8100000-0000-4000-8000-000000000001'")" = '32742666240|2'
test "$(db_psql -c "SELECT count(*) FROM mirv_agent.snapshots")" = 1
test "$(db_psql -c "SELECT count(*) FROM mirv_agent.observation_assets WHERE removed_at IS NULL")" = 1

# Repeat migration and repeat backfill are idempotent.
"${dc[@]}" run --rm --no-deps -e MIRV_DB_NAME="$tmpdb" migrate >/dev/null
test "$(db_psql -c "SELECT facts->>'memory_total_bytes'||'|'||(facts->>'memory_modules') FROM mirv_agent.observations WHERE id='f8100000-0000-4000-8000-000000000001'")" = '32742666240|2'
test "$(db_psql -c 'SELECT count(*) FROM mirv_agent.snapshots')" = 1
test "$(db_psql -c "SELECT count(*) FROM mirv_agent.observation_assets WHERE removed_at IS NULL")" = 1
echo 'PASS: schema-058 upgrade to 059 backfills memory facts from stored gzip snapshots, keeps links/history and recovers unchanged snapshots idempotently'
cleanup_memory_059
trap - EXIT
if [[ -n "$prev_exit_trap" ]]; then eval "$prev_exit_trap"; fi
