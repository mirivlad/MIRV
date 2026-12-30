#!/usr/bin/env bash
# Sourced by compose-smoke.sh with dc/env ready. Builds an isolated schema-056
# (0.5.3) database containing a previously erroneous same-model monitor link,
# applies migrations 057-058, and verifies non-destructive detection plus new
# candidate rules.
set -euo pipefail
tmpdb="mirv_pc_review_upgrade_$$"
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
cleanup_review_upgrade() { admin_psql -c "DROP DATABASE IF EXISTS $tmpdb WITH (FORCE)" >/dev/null 2>&1 || true; }
trap 'cleanup_review_upgrade; if [[ -n "$prev_exit_trap" ]]; then eval "$prev_exit_trap"; fi' EXIT
for f in cmd/mirv/migrations/*.sql; do
  case "$f" in
    *057_inventory_pc_review_fixes.sql|*058_inventory_pc_identity_fixes.sql|*059_agent_linux_memory_facts.sql) continue ;;
  esac
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
    psql -X -q -h 127.0.0.1 -U mirv_owner -d "$tmpdb" -v ON_ERROR_STOP=1 < "$f"
done
db_psql <<'SQLMETA' >/dev/null
CREATE TABLE public.mirv_schema_migrations (version integer PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now());
REVOKE ALL ON public.mirv_schema_migrations FROM PUBLIC;
GRANT SELECT ON public.mirv_schema_migrations TO mirv_runtime;
SQLMETA
python3 - > ".work/agent-pc-review-upgrade-migrations-$$.sql" <<'PYGEN'
from pathlib import Path
import hashlib
for i, path in enumerate(sorted(Path('cmd/mirv/migrations').glob('[0-9][0-9][0-9]_*.sql')), 1):
    if i > 56:
        break
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    print("INSERT INTO public.mirv_schema_migrations(version,checksum) VALUES (%d,'%s');" % (i, digest))
PYGEN
"${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
  psql -X -q -h 127.0.0.1 -U mirv_owner -d "$tmpdb" -v ON_ERROR_STOP=1 < ".work/agent-pc-review-upgrade-migrations-$$.sql"
rm -f ".work/agent-pc-review-upgrade-migrations-$$.sql"
test "$(db_psql -c 'SELECT max(version) FROM public.mirv_schema_migrations')" = 56

db_psql <<'SQL'
INSERT INTO mirv.users(id,username,display_name) VALUES
 ('a9000000-0000-4000-8000-000000000001','legacy-review-owner','Legacy Review Owner');
INSERT INTO mirv_auth.credentials(user_id,password_hash) VALUES
 ('a9000000-0000-4000-8000-000000000001','legacy-review-fixture-hash');
INSERT INTO mirv.organizations(id,name) VALUES
 ('b9000000-0000-4000-8000-000000000001','Legacy 0.5.3 monitor org');
INSERT INTO mirv.memberships(org_id,user_id,role) VALUES
 ('b9000000-0000-4000-8000-000000000001','a9000000-0000-4000-8000-000000000001','owner');
INSERT INTO mirv_dir.books(id,org_id) VALUES
 ('c9000000-0000-4000-8000-000000000001','b9000000-0000-4000-8000-000000000001');
INSERT INTO mirv_agent.registration_keys(id,org_id,key_kind,label,digest,created_by,used_count) VALUES
 ('98000000-0000-4000-8000-000000000091','b9000000-0000-4000-8000-000000000001','org','Legacy 0.5.3 key',decode(repeat('31',32),'hex'),'a9000000-0000-4000-8000-000000000001',1);
INSERT INTO mirv_agent.agents(id,org_id,created_by_key_id,hostname,os,arch,agent_version)
VALUES ('91000000-0000-4000-8000-000000000091','b9000000-0000-4000-8000-000000000001','98000000-0000-4000-8000-000000000091','legacy-review-pc','linux','amd64','0.5.3');
INSERT INTO mirv_agent.agent_credentials(id,org_id,agent_id,digest)
VALUES ('92000000-0000-4000-8000-000000000091','b9000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000091',decode(repeat('32',32),'hex'));
INSERT INTO mirv_agent.snapshots(id,org_id,agent_id,source,sample_id,content_sha256,state_sha256,payload,payload_bytes,uncompressed_bytes,collected_at,agent_version,summary)
VALUES ('93000000-0000-4000-8000-000000000091','b9000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000091','agent','94000000-0000-4000-8000-000000000091',decode(repeat('33',32),'hex'),decode(repeat('34',32),'hex'),convert_to('{}','UTF8'),2,2,'2026-12-30T12:00:00Z','0.5.3','{"host":{"hostname":"legacy-review-pc"}}');
INSERT INTO mirv_agent.observations(id,org_id,agent_id,snapshot_id,last_snapshot_id,entity_kind,facts,identity_key,match_state,manual_action) VALUES
 ('f9000000-0000-4000-8000-000000000001','b9000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000091','93000000-0000-4000-8000-000000000091','93000000-0000-4000-8000-000000000091','system','{"hostname":"legacy-review-pc","os":"Debian GNU/Linux"}','system','unmatched',''),
 ('f9000000-0000-4000-8000-000000000002','b9000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000091','93000000-0000-4000-8000-000000000091','93000000-0000-4000-8000-000000000091','component','{"component":"monitor","model":"24EA53","manufacturer":"LG","serial_number":"REVIEW-DISTINCT-1"}','component:serial:REVIEW-DISTINCT-1','matched','created'),
 ('f9000000-0000-4000-8000-000000000003','b9000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000091','93000000-0000-4000-8000-000000000091','93000000-0000-4000-8000-000000000091','component','{"component":"monitor","model":"24EA53","manufacturer":"LG","serial_number":"REVIEW-DISTINCT-2"}','component:serial:REVIEW-DISTINCT-2','matched','linked'),
 ('f9000000-0000-4000-8000-000000000004','b9000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000091','93000000-0000-4000-8000-000000000091','93000000-0000-4000-8000-000000000091','component','{"component":"peripheral","kind":"printer","name":"HP LaserJet P1005","device_class":"printer"}','component:printer:hp-laserjet-p1005','matched','created'),
 ('f9000000-0000-4000-8000-000000000005','b9000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000091','93000000-0000-4000-8000-000000000091','93000000-0000-4000-8000-000000000091','component','{"component":"monitor","model":"24EA53","manufacturer":"LG","serial_number":"REVIEW-DISTINCT-2"}','component:serial:REVIEW-DISTINCT-2','matched','created');
INSERT INTO mirv_agent.observation_identifiers(observation_id,org_id,kind,value_normalized,strength,source_key) VALUES
 ('f9000000-0000-4000-8000-000000000002','b9000000-0000-4000-8000-000000000001','serial','REVIEW-DISTINCT-1','strong','sections.monitors.serial_number'),
 ('f9000000-0000-4000-8000-000000000003','b9000000-0000-4000-8000-000000000001','serial','REVIEW-DISTINCT-2','strong','sections.monitors.serial_number'),
 ('f9000000-0000-4000-8000-000000000005','b9000000-0000-4000-8000-000000000001','serial','REVIEW-DISTINCT-2','strong','sections.monitors.serial_number');
INSERT INTO mirv_inv.assets(id,org_id,name,kind,inventory_number,serial_number,manufacturer,origin) VALUES
 ('e9000000-0000-4000-8000-000000000001','b9000000-0000-4000-8000-000000000001','24EA53','peripheral','','REVIEW-DISTINCT-1','LG','primary_inventory'),
 ('e9000000-0000-4000-8000-000000000002','b9000000-0000-4000-8000-000000000001','24EA53','peripheral','','REVIEW-DISTINCT-2','LG','primary_inventory'),
 ('e9000000-0000-4000-8000-000000000003','b9000000-0000-4000-8000-000000000001','HP LaserJet P1005','peripheral','','','','primary_inventory');
INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence,created_by) VALUES
 ('b9000000-0000-4000-8000-000000000001','f9000000-0000-4000-8000-000000000002','e9000000-0000-4000-8000-000000000001','manual','{"reason":"peripheral_adopt"}','a9000000-0000-4000-8000-000000000001'),
 ('b9000000-0000-4000-8000-000000000001','f9000000-0000-4000-8000-000000000003','e9000000-0000-4000-8000-000000000001','manual','{"reason":"peripheral_adopt"}','a9000000-0000-4000-8000-000000000001'),
 ('b9000000-0000-4000-8000-000000000001','f9000000-0000-4000-8000-000000000004','e9000000-0000-4000-8000-000000000003','manual','{"reason":"peripheral_adopt"}','a9000000-0000-4000-8000-000000000001'),
 ('b9000000-0000-4000-8000-000000000001','f9000000-0000-4000-8000-000000000005','e9000000-0000-4000-8000-000000000002','manual','{"reason":"peripheral_adopt"}','a9000000-0000-4000-8000-000000000001');
INSERT INTO mirv_auth.sessions(token_hash,user_id,expires_at) VALUES
 (sha256(convert_to('review-upgrade-session','UTF8')),'a9000000-0000-4000-8000-000000000001',now()+interval '1 hour');
SQL

# Apply migrations 057-058 with the new image against the populated schema-056 DB.
"${dc[@]}" run --rm --no-deps -e MIRV_DB_NAME="$tmpdb" migrate
test "$(db_psql -c 'SELECT max(version) FROM public.mirv_schema_migrations')" = 59
# Existing cards and links are preserved, including the old erroneous link.
test "$(db_psql -c "SELECT count(*) FROM mirv_inv.assets WHERE org_id='b9000000-0000-4000-8000-000000000001'")" = 3
test "$(db_psql -c "SELECT serial_number FROM mirv_inv.assets WHERE id='e9000000-0000-4000-8000-000000000001'")" = 'REVIEW-DISTINCT-1'
test "$(db_psql -c "SELECT serial_number FROM mirv_inv.assets WHERE id='e9000000-0000-4000-8000-000000000002'")" = 'REVIEW-DISTINCT-2'
test "$(db_psql -c "SELECT count(*) FROM mirv_agent.observation_assets WHERE removed_at IS NULL")" = 4
test "$(db_psql -c "SELECT asset_id FROM mirv_agent.observation_assets WHERE observation_id='f9000000-0000-4000-8000-000000000003' AND removed_at IS NULL")" = 'e9000000-0000-4000-8000-000000000001'
# The conflicting monitor link and the legacy weak printer link are reported
# as open discrepancies without touching cards or links.
test "$(db_psql -c "SELECT count(*) FROM mirv_agent.discrepancies WHERE org_id='b9000000-0000-4000-8000-000000000001'")" = 2
test "$(db_psql -c "SELECT observation_id||'|'||asset_id||'|'||status||'|'||(details->>'reason')||'|'||(details->>'issue')||'|'||(details->>'observed_serial')||'|'||(details->>'target_serial') FROM mirv_agent.discrepancies WHERE observation_id='f9000000-0000-4000-8000-000000000003'")" = 'f9000000-0000-4000-8000-000000000003|e9000000-0000-4000-8000-000000000001|open|peripheral_link_review|strong_identifier_conflict|REVIEW-DISTINCT-2|REVIEW-DISTINCT-1'
test "$(db_psql -c "SELECT observation_id||'|'||asset_id||'|'||status||'|'||(details->>'reason')||'|'||(details->>'issue') FROM mirv_agent.discrepancies WHERE observation_id='f9000000-0000-4000-8000-000000000004'")" = 'f9000000-0000-4000-8000-000000000004|e9000000-0000-4000-8000-000000000003|open|peripheral_link_review|weak_identity_unverified'
# Detail API exposes the discrepancy without hiding the legacy link.
detail_json="$(runtime_psql -c "SELECT mirv_agent.discovered_detail(sha256(convert_to('review-upgrade-session','UTF8')),'f9000000-0000-4000-8000-000000000003'::uuid)")"
test "$(db_psql -c "SELECT (('$detail_json'::jsonb)->'matches'->0->>'asset_id')")" = 'e9000000-0000-4000-8000-000000000001'
test "$(db_psql -c "SELECT (('$detail_json'::jsonb)->'discrepancies'->0->'details'->>'reason')")" = peripheral_link_review
# New candidate matching: distinct serial candidates only, shared printer name only.
cand2="$(db_psql -c "SELECT mirv_agent.peripheral_candidates('b9000000-0000-4000-8000-000000000001','f9000000-0000-4000-8000-000000000003'::uuid)")"
test "$(db_psql -c "SELECT jsonb_array_length('$cand2'::jsonb)")" = 1
test "$(db_psql -c "SELECT ('$cand2'::jsonb)->0->>'asset_id'")" = 'e9000000-0000-4000-8000-000000000002'
cand1="$(db_psql -c "SELECT mirv_agent.peripheral_candidates('b9000000-0000-4000-8000-000000000001','f9000000-0000-4000-8000-000000000002'::uuid)")"
test "$(db_psql -c "SELECT jsonb_array_length('$cand1'::jsonb)")" = 1
test "$(db_psql -c "SELECT ('$cand1'::jsonb)->0->>'asset_id'")" = 'e9000000-0000-4000-8000-000000000001'
candp="$(db_psql -c "SELECT mirv_agent.peripheral_candidates('b9000000-0000-4000-8000-000000000001','f9000000-0000-4000-8000-000000000004'::uuid)")"
test "$(db_psql -c "SELECT jsonb_array_length('$candp'::jsonb)")" = 1
test "$(db_psql -c "SELECT ('$candp'::jsonb)->0->>'asset_id'")" = 'e9000000-0000-4000-8000-000000000003'
test "$(db_psql -c "SELECT ('$candp'::jsonb)->0->>'reason'")" = name
echo 'PASS: schema-056 (0.5.3) upgrade through 058 preserves cards/links, flags conflicting monitor and weak legacy printer links non-destructively and keeps candidate rules'
cleanup_review_upgrade
trap - EXIT
if [[ -n "$prev_exit_trap" ]]; then eval "$prev_exit_trap"; fi
