#!/usr/bin/env bash
# Sourced by compose-smoke.sh with dc/env ready. Builds an isolated schema-057
# (0.5.4) database with legacy weak/EDID links and an inventory-number-only
# card, applies migration 058, and verifies non-destructive detection and
# stricter peripheral identity rules.
set -euo pipefail
tmpdb="mirv_pc_identity_upgrade_$$"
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
cleanup_identity_058() { admin_psql -c "DROP DATABASE IF EXISTS $tmpdb WITH (FORCE)" >/dev/null 2>&1 || true; }
trap 'cleanup_identity_058; if [[ -n "$prev_exit_trap" ]]; then eval "$prev_exit_trap"; fi' EXIT
for f in cmd/mirv/migrations/*.sql; do
  case "$f" in
    *058_inventory_pc_identity_fixes.sql|*059_agent_linux_memory_facts.sql) continue ;;
  esac
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
    psql -X -q -h 127.0.0.1 -U mirv_owner -d "$tmpdb" -v ON_ERROR_STOP=1 < "$f"
done
db_psql <<'SQLMETA' >/dev/null
CREATE TABLE public.mirv_schema_migrations (version integer PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now());
REVOKE ALL ON public.mirv_schema_migrations FROM PUBLIC;
GRANT SELECT ON public.mirv_schema_migrations TO mirv_runtime;
SQLMETA
python3 - > ".work/agent-pc-identity058-migrations-$$.sql" <<'PYGEN'
from pathlib import Path
import hashlib
for i, path in enumerate(sorted(Path('cmd/mirv/migrations').glob('[0-9][0-9][0-9]_*.sql')), 1):
    if i > 57:
        break
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    print("INSERT INTO public.mirv_schema_migrations(version,checksum) VALUES (%d,'%s');" % (i, digest))
PYGEN
"${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
  psql -X -q -h 127.0.0.1 -U mirv_owner -d "$tmpdb" -v ON_ERROR_STOP=1 < ".work/agent-pc-identity058-migrations-$$.sql"
rm -f ".work/agent-pc-identity058-migrations-$$.sql"
test "$(db_psql -c 'SELECT max(version) FROM public.mirv_schema_migrations')" = 57

db_psql <<'SQL'
INSERT INTO mirv.users(id,username,display_name) VALUES
 ('a7000000-0000-4000-8000-000000000001','legacy-054-owner','Legacy 0.5.4 Owner');
INSERT INTO mirv_auth.credentials(user_id,password_hash) VALUES
 ('a7000000-0000-4000-8000-000000000001','legacy-054-fixture-hash');
INSERT INTO mirv.organizations(id,name) VALUES
 ('b7000000-0000-4000-8000-000000000001','Legacy 0.5.4 identity org');
INSERT INTO mirv.memberships(org_id,user_id,role) VALUES
 ('b7000000-0000-4000-8000-000000000001','a7000000-0000-4000-8000-000000000001','owner');
INSERT INTO mirv_dir.books(id,org_id) VALUES
 ('c7000000-0000-4000-8000-000000000001','b7000000-0000-4000-8000-000000000001');
INSERT INTO mirv_agent.registration_keys(id,org_id,key_kind,label,digest,created_by,used_count) VALUES
 ('98000000-0000-4000-8000-000000000071','b7000000-0000-4000-8000-000000000001','org','Legacy 0.5.4 key',decode(repeat('71',32),'hex'),'a7000000-0000-4000-8000-000000000001',1);
INSERT INTO mirv_agent.agents(id,org_id,created_by_key_id,hostname,os,arch,agent_version)
VALUES ('91000000-0000-4000-8000-000000000071','b7000000-0000-4000-8000-000000000001','98000000-0000-4000-8000-000000000071','legacy-054-pc','linux','amd64','0.5.4');
INSERT INTO mirv_agent.agent_credentials(id,org_id,agent_id,digest)
VALUES ('92000000-0000-4000-8000-000000000071','b7000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000071',decode(repeat('72',32),'hex'));
INSERT INTO mirv_agent.snapshots(id,org_id,agent_id,source,sample_id,content_sha256,state_sha256,payload,payload_bytes,uncompressed_bytes,collected_at,agent_version,summary)
VALUES ('93000000-0000-4000-8000-000000000071','b7000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000071','agent','94000000-0000-4000-8000-000000000071',decode(repeat('73',32),'hex'),decode(repeat('74',32),'hex'),convert_to('{}','UTF8'),2,2,'2026-12-30T18:00:00Z','0.5.4','{"host":{"hostname":"legacy-054-pc"}}');
INSERT INTO mirv_agent.observations(id,org_id,agent_id,snapshot_id,last_snapshot_id,entity_kind,facts,identity_key,match_state,manual_action) VALUES
 ('f7000000-0000-4000-8000-000000000001','b7000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000071','93000000-0000-4000-8000-000000000071','93000000-0000-4000-8000-000000000071','system','{"hostname":"legacy-054-pc","os":"Debian GNU/Linux"}','system','unmatched',''),
 ('f7000000-0000-4000-8000-000000000002','b7000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000071','93000000-0000-4000-8000-000000000071','93000000-0000-4000-8000-000000000071','component','{"component":"monitor","model":"24EA53","manufacturer":"LG"}','component:nat:weak-monitor','matched','linked'),
 ('f7000000-0000-4000-8000-000000000003','b7000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000071','93000000-0000-4000-8000-000000000071','93000000-0000-4000-8000-000000000071','component','{"component":"monitor","model":"24EA53","manufacturer":"LG","edid_hash":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}','component:edid:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','matched','created'),
 ('f7000000-0000-4000-8000-000000000004','b7000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000071','93000000-0000-4000-8000-000000000071','93000000-0000-4000-8000-000000000071','component','{"component":"peripheral","kind":"printer","name":"HP LaserJet P1005","device_class":"printer"}','component:printer:hp-laserjet-p1005','matched','linked'),
 ('f7000000-0000-4000-8000-000000000005','b7000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000071','93000000-0000-4000-8000-000000000071','93000000-0000-4000-8000-000000000071','component','{"component":"monitor","model":"24EA53","manufacturer":"LG","serial_number":"VALID-SERIAL-1"}','component:serial:VALID-SERIAL-1','matched','created');
UPDATE mirv_agent.observations SET manual_action='linked' WHERE id IN ('f7000000-0000-4000-8000-000000000002','f7000000-0000-4000-8000-000000000004');
UPDATE mirv_agent.observations SET manual_action='created' WHERE id IN ('f7000000-0000-4000-8000-000000000003','f7000000-0000-4000-8000-000000000005');
INSERT INTO mirv_agent.observation_identifiers(observation_id,org_id,kind,value_normalized,strength,source_key) VALUES
 ('f7000000-0000-4000-8000-000000000003','b7000000-0000-4000-8000-000000000001','edid_hash','sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','strong','sections.monitors.edid_hash'),
 ('f7000000-0000-4000-8000-000000000005','b7000000-0000-4000-8000-000000000001','serial','VALID-SERIAL-1','strong','sections.monitors.serial_number');
INSERT INTO mirv_inv.assets(id,org_id,name,kind,inventory_number,serial_number,manufacturer,origin) VALUES
 ('e7000000-0000-4000-8000-000000000001','b7000000-0000-4000-8000-000000000001','24EA53','peripheral','','','LG','primary_inventory'),
 ('e7000000-0000-4000-8000-000000000002','b7000000-0000-4000-8000-000000000001','24EA53','peripheral','','','LG','primary_inventory'),
 ('e7000000-0000-4000-8000-000000000003','b7000000-0000-4000-8000-000000000001','HP LaserJet P1005','peripheral','PRN-STRONG-1','','','primary_inventory'),
 ('e7000000-0000-4000-8000-000000000004','b7000000-0000-4000-8000-000000000001','24EA53','peripheral','','VALID-SERIAL-1','LG','primary_inventory');
INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence,created_by) VALUES
 ('b7000000-0000-4000-8000-000000000001','f7000000-0000-4000-8000-000000000002','e7000000-0000-4000-8000-000000000001','manual','{"reason":"peripheral_adopt"}','a7000000-0000-4000-8000-000000000001'),
 ('b7000000-0000-4000-8000-000000000001','f7000000-0000-4000-8000-000000000003','e7000000-0000-4000-8000-000000000002','manual','{"reason":"peripheral_adopt"}','a7000000-0000-4000-8000-000000000001'),
 ('b7000000-0000-4000-8000-000000000001','f7000000-0000-4000-8000-000000000004','e7000000-0000-4000-8000-000000000003','manual','{"reason":"peripheral_adopt"}','a7000000-0000-4000-8000-000000000001'),
 ('b7000000-0000-4000-8000-000000000001','f7000000-0000-4000-8000-000000000005','e7000000-0000-4000-8000-000000000004','manual','{"reason":"peripheral_adopt"}','a7000000-0000-4000-8000-000000000001');
INSERT INTO mirv_auth.sessions(token_hash,user_id,expires_at) VALUES
 (sha256(convert_to('review058-session','UTF8')),'a7000000-0000-4000-8000-000000000001',now()+interval '1 hour');
SQL

# Apply migration 058 with the new image against the populated schema-057 DB.
"${dc[@]}" run --rm --no-deps -e MIRV_DB_NAME="$tmpdb" migrate >/dev/null
test "$(db_psql -c 'SELECT max(version) FROM public.mirv_schema_migrations')" = 59
# Cards, identifiers and active links are preserved unchanged.
test "$(db_psql -c "SELECT count(*) FROM mirv_inv.assets WHERE org_id='b7000000-0000-4000-8000-000000000001'")" = 4
test "$(db_psql -c "SELECT count(*) FROM mirv_agent.observation_assets WHERE removed_at IS NULL")" = 4
test "$(db_psql -c "SELECT inventory_number||'|'||serial_number FROM mirv_inv.assets WHERE id='e7000000-0000-4000-8000-000000000003'")" = 'PRN-STRONG-1|'
test "$(db_psql -c "SELECT asset_id FROM mirv_agent.observation_assets WHERE observation_id='f7000000-0000-4000-8000-000000000003' AND removed_at IS NULL")" = 'e7000000-0000-4000-8000-000000000002'
# Weak name-only and EDID-only links are flagged; inventory_number makes the
# printer card strong, and the valid serial link is not flagged.
test "$(db_psql -c "SELECT count(*) FROM mirv_agent.discrepancies WHERE org_id='b7000000-0000-4000-8000-000000000001'")" = 3
test "$(db_psql -c "SELECT count(*) FROM mirv_agent.discrepancies WHERE observation_id='f7000000-0000-4000-8000-000000000002' AND asset_id='e7000000-0000-4000-8000-000000000001' AND status='open' AND details->>'reason'='peripheral_link_review' AND details->>'issue'='weak_identity_unverified'")" = 1
test "$(db_psql -c "SELECT count(*) FROM mirv_agent.discrepancies WHERE observation_id='f7000000-0000-4000-8000-000000000003' AND asset_id='e7000000-0000-4000-8000-000000000002' AND status='open' AND details->>'reason'='peripheral_link_review' AND details->>'issue'='strong_identifier_unverified'")" = 1
test "$(db_psql -c "SELECT count(*) FROM mirv_agent.discrepancies WHERE observation_id='f7000000-0000-4000-8000-000000000004' AND asset_id='e7000000-0000-4000-8000-000000000003' AND status='open' AND details->>'reason'='peripheral_link_review' AND details->>'issue'='weak_identity_unverified' AND details->>'target_inventory_number'='PRN-STRONG-1'")" = 1
test "$(db_psql -c "SELECT count(*) FROM mirv_agent.discrepancies WHERE observation_id='f7000000-0000-4000-8000-000000000005'")" = 0
# Strong identity helper counts normalized inventory_number without serial.
test "$(db_psql -c "SELECT mirv_agent.peripheral_asset_has_strong('b7000000-0000-4000-8000-000000000001','e7000000-0000-4000-8000-000000000003'::uuid)")" = t
test "$(db_psql -c "SELECT mirv_agent.peripheral_asset_has_strong('b7000000-0000-4000-8000-000000000001','e7000000-0000-4000-8000-000000000001'::uuid)")" = f
test "$(db_psql -c "SELECT mirv_agent.peripheral_asset_has_strong('b7000000-0000-4000-8000-000000000001','e7000000-0000-4000-8000-000000000002'::uuid)")" = t
# Candidates: weak monitor is only a suggestion; EDID-only and inventory-only
# cards are not auto-matched by name; valid serial is a strong match.
cand_w="$(db_psql -c "SELECT mirv_agent.peripheral_candidates('b7000000-0000-4000-8000-000000000001','f7000000-0000-4000-8000-000000000002'::uuid)")"
test "$(db_psql -c "SELECT jsonb_array_length('$cand_w'::jsonb)")" = 1
test "$(db_psql -c "SELECT ('$cand_w'::jsonb)->0->>'asset_id'")" = 'e7000000-0000-4000-8000-000000000001'
test "$(db_psql -c "SELECT ('$cand_w'::jsonb)->0->>'reason'")" = name
test "$(db_psql -c "SELECT jsonb_array_length(mirv_agent.peripheral_candidates('b7000000-0000-4000-8000-000000000001','f7000000-0000-4000-8000-000000000003'::uuid))")" = 0
test "$(db_psql -c "SELECT jsonb_array_length(mirv_agent.peripheral_candidates('b7000000-0000-4000-8000-000000000001','f7000000-0000-4000-8000-000000000004'::uuid))")" = 0
cand_s="$(db_psql -c "SELECT mirv_agent.peripheral_candidates('b7000000-0000-4000-8000-000000000001','f7000000-0000-4000-8000-000000000005'::uuid)")"
test "$(db_psql -c "SELECT jsonb_array_length('$cand_s'::jsonb)")" = 1
test "$(db_psql -c "SELECT ('$cand_s'::jsonb)->0->>'asset_id'")" = 'e7000000-0000-4000-8000-000000000004'
test "$(db_psql -c "SELECT ('$cand_s'::jsonb)->0->>'reason'")" = strong
# Preview distinguishes strong reuse from explicit choice and creation.
preview_json="$(runtime_psql -c "SELECT mirv_agent.discovered_adoption_preview(sha256(convert_to('review058-session','UTF8')),'f7000000-0000-4000-8000-000000000001'::uuid,NULL)")"
test "$(db_psql -c "SELECT x->>'action' FROM jsonb_array_elements(('$preview_json'::jsonb)->'peripherals') x WHERE x->>'observation_id'='f7000000-0000-4000-8000-000000000002'")" = ambiguous
test "$(db_psql -c "SELECT x->>'action' FROM jsonb_array_elements(('$preview_json'::jsonb)->'peripherals') x WHERE x->>'observation_id'='f7000000-0000-4000-8000-000000000003'")" = create
test "$(db_psql -c "SELECT x->>'action' FROM jsonb_array_elements(('$preview_json'::jsonb)->'peripherals') x WHERE x->>'observation_id'='f7000000-0000-4000-8000-000000000004'")" = create
test "$(db_psql -c "SELECT x->>'action' FROM jsonb_array_elements(('$preview_json'::jsonb)->'peripherals') x WHERE x->>'observation_id'='f7000000-0000-4000-8000-000000000005'")" = reuse
# Repeat migration is a no-op for discrepancies and preserves data.
"${dc[@]}" run --rm --no-deps -e MIRV_DB_NAME="$tmpdb" migrate >/dev/null
test "$(db_psql -c "SELECT count(*) FROM mirv_agent.discrepancies WHERE org_id='b7000000-0000-4000-8000-000000000001'")" = 3
test "$(db_psql -c "SELECT has_function_privilege('mirv_runtime','mirv_agent.peripheral_candidates(uuid,uuid)','EXECUTE')")" = f
test "$(db_psql -c "SELECT has_function_privilege('mirv_runtime','mirv_agent.discovered_adoption_preview(bytea,uuid,uuid)','EXECUTE')")" = t
echo 'PASS: schema-057 (0.5.4) upgrade through 058 preserves cards/links, flags weak/EDID/inventory legacy links non-destructively and enforces explicit peripheral choice'
cleanup_identity_058
trap - EXIT
if [[ -n "$prev_exit_trap" ]]; then eval "$prev_exit_trap"; fi
