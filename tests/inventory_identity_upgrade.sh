#!/usr/bin/env bash
# Verify migrations 049/050 preserve legacy duplicates, flag them, recalculate
# remaining group flags on correction, and backfill legacy identity fields from
# confirmed observation links. Run from compose-smoke.sh with dc/env ready.
set -euo pipefail
tmpdb="mirv_identity_upgrade_$$"
admin_psql() {
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
    psql -X -h 127.0.0.1 -U mirv_owner -d postgres -v ON_ERROR_STOP=1 -At "$@"
}
db_psql() {
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
    psql -X -h 127.0.0.1 -U mirv_owner -d "$tmpdb" -v ON_ERROR_STOP=1 -At "$@"
}
admin_psql -c "DO \$\$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='mirv_runtime') THEN CREATE ROLE mirv_runtime LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS; END IF; END \$\$;" >/dev/null
admin_psql -c "CREATE DATABASE $tmpdb OWNER mirv_owner" >/dev/null
prev_exit_trap="$(trap -p EXIT || true)"
cleanup_identity_upgrade() { admin_psql -c "DROP DATABASE IF EXISTS $tmpdb WITH (FORCE)" >/dev/null 2>&1 || true; }
trap 'cleanup_identity_upgrade; if declare -F cleanup >/dev/null 2>&1; then cleanup; fi' EXIT
for f in cmd/mirv/migrations/*.sql; do
  case "$f" in
    *049_inventory_identity_uniqueness.sql|*050_inventory_identity_review_fixes.sql|*051_agent_unsigned_artifacts.sql|*052_inventory_mcp_parity.sql|*053_runbooks_mcp_parity.sql|*054_agent_keyless_enrollment.sql|*055_agent_inventory_status_links.sql|*056_inventory_pc_adoption.sql|*057_inventory_pc_review_fixes.sql|*058_inventory_pc_identity_fixes.sql|*059_agent_linux_memory_facts.sql) continue ;;
  esac
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
    psql -X -q -h 127.0.0.1 -U mirv_owner -d "$tmpdb" -v ON_ERROR_STOP=1 < "$f"
done
test "$(db_psql -c 'SELECT count(*) FROM mirv_inv.assets')" = 0
db_psql <<'SQL'
INSERT INTO mirv.users(id,username,display_name) VALUES
 ('a0000000-0000-4000-8000-000000000001','legacy-identity','Legacy identity');
INSERT INTO mirv.organizations(id,name) VALUES
 ('b0000000-0000-4000-8000-000000000001','Legacy duplicates'),
 ('b0000000-0000-4000-8000-000000000002','Legacy PC SSD'),
 ('b0000000-0000-4000-8000-000000000003','Other organization'),
 ('b0000000-0000-4000-8000-000000000004','Legacy contradictions'),
 ('b0000000-0000-4000-8000-000000000005','Legacy backfill collisions');
INSERT INTO mirv.memberships(org_id,user_id,role) VALUES
 ('b0000000-0000-4000-8000-000000000001','a0000000-0000-4000-8000-000000000001','owner'),
 ('b0000000-0000-4000-8000-000000000002','a0000000-0000-4000-8000-000000000001','owner'),
 ('b0000000-0000-4000-8000-000000000004','a0000000-0000-4000-8000-000000000001','owner'),
 ('b0000000-0000-4000-8000-000000000005','a0000000-0000-4000-8000-000000000001','owner');
INSERT INTO mirv_inv.assets(id,org_id,name,kind,inventory_number,serial_number) VALUES
 ('c0000000-0000-4000-8000-000000000001','b0000000-0000-4000-8000-000000000001','Legacy serial A','server','INV-S1','DUP-S'),
 ('c0000000-0000-4000-8000-000000000002','b0000000-0000-4000-8000-000000000001','Legacy serial B','server','INV-S2','DUP-S'),
 ('c0000000-0000-4000-8000-000000000003','b0000000-0000-4000-8000-000000000001','Legacy inventory A','pc','DUP-I','INV-OWN-1'),
 ('c0000000-0000-4000-8000-000000000004','b0000000-0000-4000-8000-000000000001','Legacy inventory B','network','DUP-I','INV-OWN-2'),
 ('c0000000-0000-4000-8000-000000000005','b0000000-0000-4000-8000-000000000001','Legacy component A','component','INV-C1','DUP-C'),
 ('c0000000-0000-4000-8000-000000000006','b0000000-0000-4000-8000-000000000001','Legacy component B','component','INV-C2','DUP-C'),
 ('c0000000-0000-4000-8000-000000000007','b0000000-0000-4000-8000-000000000001','Legacy org A','server','INV-O1','DUP-O'),
 ('c0000000-0000-4000-8000-000000000008','b0000000-0000-4000-8000-000000000001','Legacy org B','server','INV-O2','DUP-O'),
 ('c0000000-0000-4000-8000-000000000009','b0000000-0000-4000-8000-000000000001','Legacy mfr A','server','INV-M1','DUP-M'),
 ('c0000000-0000-4000-8000-000000000010','b0000000-0000-4000-8000-000000000001','Legacy mfr B','server','INV-M2','DUP-M');
INSERT INTO mirv_inv.assets(id,org_id,name,kind,parent_id,allocation,inventory_number,serial_number) VALUES
 ('d0000000-0000-4000-8000-000000000001','b0000000-0000-4000-8000-000000000002','Legacy PC','pc',NULL,'service','','LEG-PC');
INSERT INTO mirv_inv.assets(id,org_id,name,kind,parent_id,allocation,inventory_number,serial_number) VALUES
 ('d0000000-0000-4000-8000-000000000002','b0000000-0000-4000-8000-000000000002','Legacy SSD','component','d0000000-0000-4000-8000-000000000001','service','','LEG-SSD');
INSERT INTO mirv_agent.snapshots(id,org_id,source,sample_id,content_sha256,state_sha256,payload,payload_bytes,uncompressed_bytes,collected_at,agent_version,warnings,errors,summary,imported_by)
VALUES
 ('e0000000-0000-4000-8000-000000000001','b0000000-0000-4000-8000-000000000001','offline',gen_random_uuid(),sha256(convert_to('legacy1','UTF8')),sha256(convert_to('legacy1','UTF8')),'\x00'::bytea,1,1,now(),'1.0.0','[]','[]','{}','a0000000-0000-4000-8000-000000000001'),
 ('e0000000-0000-4000-8000-000000000002','b0000000-0000-4000-8000-000000000002','offline',gen_random_uuid(),sha256(convert_to('legacy2','UTF8')),sha256(convert_to('legacy2','UTF8')),'\x00'::bytea,1,1,now(),'1.0.0','[]','[]','{}','a0000000-0000-4000-8000-000000000001'),
 ('e0000000-0000-4000-8000-000000000004','b0000000-0000-4000-8000-000000000004','offline',gen_random_uuid(),sha256(convert_to('legacy4','UTF8')),sha256(convert_to('legacy4','UTF8')),'\x00'::bytea,1,1,now(),'1.0.0','[]','[]','{}','a0000000-0000-4000-8000-000000000001'),
 ('e0000000-0000-4000-8000-000000000005','b0000000-0000-4000-8000-000000000005','offline',gen_random_uuid(),sha256(convert_to('legacy5','UTF8')),sha256(convert_to('legacy5','UTF8')),'\x00'::bytea,1,1,now(),'1.0.0','[]','[]','{}','a0000000-0000-4000-8000-000000000001');
INSERT INTO mirv_agent.observations(id,org_id,snapshot_id,entity_kind,facts,last_snapshot_id,identity_key,match_state,manual_action) VALUES
 ('f0000000-0000-4000-8000-000000000001','b0000000-0000-4000-8000-000000000002','e0000000-0000-4000-8000-000000000002','system',
  '{"hostname":"legacy-pc","manufacturer":"Example ARM","vendor":"Example ARM"}','e0000000-0000-4000-8000-000000000002','system','matched','linked'),
 ('f0000000-0000-4000-8000-000000000002','b0000000-0000-4000-8000-000000000002','e0000000-0000-4000-8000-000000000002','component',
  '{"component":"disk","model":"Legacy SSD","hostname":"legacy-pc"}','e0000000-0000-4000-8000-000000000002','component:serial:LEG-SSD','matched','created'),
 ('f0000000-0000-4000-8000-000000000003','b0000000-0000-4000-8000-000000000004','e0000000-0000-4000-8000-000000000004','component',
  '{"component":"disk","model":"Contradiction A","manufacturer":"Mfr A"}','e0000000-0000-4000-8000-000000000004','component:serial:CONTRA-A','unmatched',''),
 ('f0000000-0000-4000-8000-000000000004','b0000000-0000-4000-8000-000000000004','e0000000-0000-4000-8000-000000000004','component',
  '{"component":"cpu","model":"Contradiction B","manufacturer":"Mfr B"}','e0000000-0000-4000-8000-000000000004','component:serial:CONTRA-B','unmatched',''),
 ('f0000000-0000-4000-8000-000000000005','b0000000-0000-4000-8000-000000000004','e0000000-0000-4000-8000-000000000004','component',
  '{"component":"disk","model":"Manual watchdog","manufacturer":"OtherCo"}','e0000000-0000-4000-8000-000000000004','component:serial:MANUAL-1','unmatched',''),
 ('f0000000-0000-4000-8000-000000000006','b0000000-0000-4000-8000-000000000004','e0000000-0000-4000-8000-000000000004','component',
  '{"component":"disk","model":"Partial manual","manufacturer":"OtherCo"}','e0000000-0000-4000-8000-000000000004','component:serial:MANUAL-2','unmatched',''),
 ('f0000000-0000-4000-8000-000000000021','b0000000-0000-4000-8000-000000000005','e0000000-0000-4000-8000-000000000005','component',
  '{"component":"disk","manufacturer":"Acme"}','e0000000-0000-4000-8000-000000000005','component:serial:COLL-1:a','matched',''),
 ('f0000000-0000-4000-8000-000000000022','b0000000-0000-4000-8000-000000000005','e0000000-0000-4000-8000-000000000005','component',
  '{"component":"disk","manufacturer":"Acme"}','e0000000-0000-4000-8000-000000000005','component:serial:COLL-1:b','matched',''),
 ('f0000000-0000-4000-8000-000000000023','b0000000-0000-4000-8000-000000000005','e0000000-0000-4000-8000-000000000005','component',
  '{"manufacturer":"Acme"}','e0000000-0000-4000-8000-000000000005','component:serial:COLL-2:a','matched',''),
 ('f0000000-0000-4000-8000-000000000024','b0000000-0000-4000-8000-000000000005','e0000000-0000-4000-8000-000000000005','component',
  '{"component":"disk"}','e0000000-0000-4000-8000-000000000005','component:serial:COLL-2:b','matched','');
INSERT INTO mirv_agent.observation_identifiers(observation_id,org_id,kind,value_normalized,strength,source_key) VALUES
 ('f0000000-0000-4000-8000-000000000001','b0000000-0000-4000-8000-000000000002','serial','LEG-PC','strong',''),
 ('f0000000-0000-4000-8000-000000000002','b0000000-0000-4000-8000-000000000002','serial','LEG-SSD','strong','');
INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence,created_by) VALUES
 ('b0000000-0000-4000-8000-000000000002','f0000000-0000-4000-8000-000000000001','d0000000-0000-4000-8000-000000000001','manual',
  '{"action":"link_existing","origin":"primary_inventory"}','a0000000-0000-4000-8000-000000000001'),
 ('b0000000-0000-4000-8000-000000000002','f0000000-0000-4000-8000-000000000002','d0000000-0000-4000-8000-000000000002','manual',
  '{"action":"inventory_suggestion_confirm","origin":"primary_inventory"}','a0000000-0000-4000-8000-000000000001');
INSERT INTO mirv_inv.assets(id,org_id,name,kind,inventory_number,serial_number) VALUES
 ('d0000000-0000-4000-8000-000000000003','b0000000-0000-4000-8000-000000000004','Contradictory component','component','INV-CONTRA','CONTRA-A'),
 ('d0000000-0000-4000-8000-000000000004','b0000000-0000-4000-8000-000000000004','Manual component','component','INV-MANUAL','MANUAL-1');
SQL

"${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
  psql -X -q -h 127.0.0.1 -U mirv_owner -d "$tmpdb" -v ON_ERROR_STOP=1 < cmd/mirv/migrations/049_inventory_identity_uniqueness.sql
test "$(db_psql -c 'SELECT count(*) FROM mirv_inv.assets')" = 14
test "$(db_psql -c "SELECT string_agg(name||':'||serial_conflict::text||':'||inventory_conflict::text,',' ORDER BY id) FROM mirv_inv.assets WHERE org_id='b0000000-0000-4000-8000-000000000001'")" = \
  'Legacy serial A:true:false,Legacy serial B:true:false,Legacy inventory A:false:true,Legacy inventory B:false:true,Legacy component A:true:false,Legacy component B:true:false,Legacy org A:true:false,Legacy org B:true:false,Legacy mfr A:true:false,Legacy mfr B:true:false'
test "$(db_psql -c "SELECT count(*) FROM pg_indexes WHERE schemaname='mirv_inv' AND indexname IN ('inv_assets_serial_unique','inv_assets_inventory_unique')")" = 2
# A manually known value already present at 049 is preserved by 050.
db_psql <<'SQL'
UPDATE mirv_inv.assets SET manufacturer='ManualCo',component_type='cpu' WHERE id='d0000000-0000-4000-8000-000000000004';
INSERT INTO mirv_inv.assets(id,org_id,name,kind,inventory_number,serial_number,component_type) VALUES
 ('d0000000-0000-4000-8000-000000000005','b0000000-0000-4000-8000-000000000004','Partial manual component','component','INV-MANUAL2','MANUAL-2','cpu');
INSERT INTO mirv_inv.assets(id,org_id,name,kind,inventory_number,serial_number,manufacturer,component_type) VALUES
 ('d0000000-0000-4000-8000-000000000021','b0000000-0000-4000-8000-000000000005','Collision A','component','INV-COLL-1A','COLL-1','Acme',''),
 ('d0000000-0000-4000-8000-000000000022','b0000000-0000-4000-8000-000000000005','Collision B','component','INV-COLL-1B','COLL-1','','disk'),
 ('d0000000-0000-4000-8000-000000000023','b0000000-0000-4000-8000-000000000005','Transient A','component','INV-COLL-2A','COLL-2','',''),
 ('d0000000-0000-4000-8000-000000000024','b0000000-0000-4000-8000-000000000005','Transient B','component','INV-COLL-2B','COLL-2','Acme','');
INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence,created_by) VALUES
 ('b0000000-0000-4000-8000-000000000005','f0000000-0000-4000-8000-000000000021','d0000000-0000-4000-8000-000000000021','manual','{}','a0000000-0000-4000-8000-000000000001'),
 ('b0000000-0000-4000-8000-000000000005','f0000000-0000-4000-8000-000000000022','d0000000-0000-4000-8000-000000000022','manual','{}','a0000000-0000-4000-8000-000000000001'),
 ('b0000000-0000-4000-8000-000000000005','f0000000-0000-4000-8000-000000000023','d0000000-0000-4000-8000-000000000023','manual','{}','a0000000-0000-4000-8000-000000000001'),
 ('b0000000-0000-4000-8000-000000000005','f0000000-0000-4000-8000-000000000024','d0000000-0000-4000-8000-000000000024','manual','{}','a0000000-0000-4000-8000-000000000001'),
 ('b0000000-0000-4000-8000-000000000004','f0000000-0000-4000-8000-000000000003','d0000000-0000-4000-8000-000000000003','manual','{}','a0000000-0000-4000-8000-000000000001'),
 ('b0000000-0000-4000-8000-000000000004','f0000000-0000-4000-8000-000000000004','d0000000-0000-4000-8000-000000000003','manual','{}','a0000000-0000-4000-8000-000000000001'),
 ('b0000000-0000-4000-8000-000000000004','f0000000-0000-4000-8000-000000000005','d0000000-0000-4000-8000-000000000004','manual','{}','a0000000-0000-4000-8000-000000000001'),
 ('b0000000-0000-4000-8000-000000000004','f0000000-0000-4000-8000-000000000006','d0000000-0000-4000-8000-000000000005','manual','{}','a0000000-0000-4000-8000-000000000001');
SQL
"${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
  psql -X -q -h 127.0.0.1 -U mirv_owner -d "$tmpdb" -v ON_ERROR_STOP=1 < cmd/mirv/migrations/050_inventory_identity_review_fixes.sql
# Backfill from confirmed links: old PC and installed SSD; manual/contradictory untouched.
test "$(db_psql -c "SELECT manufacturer||'|'||component_type||'|'||serial_conflict::text FROM mirv_inv.assets WHERE id='d0000000-0000-4000-8000-000000000001'")" = 'Example ARM||false'
test "$(db_psql -c "SELECT manufacturer||'|'||component_type||'|'||serial_conflict::text FROM mirv_inv.assets WHERE id='d0000000-0000-4000-8000-000000000002'")" = '|disk|false'
test "$(db_psql -c "SELECT manufacturer||'|'||component_type FROM mirv_inv.assets WHERE id='d0000000-0000-4000-8000-000000000003'")" = '|'
test "$(db_psql -c "SELECT manufacturer||'|'||component_type FROM mirv_inv.assets WHERE id='d0000000-0000-4000-8000-000000000004'")" = 'ManualCo|cpu'
test "$(db_psql -c "SELECT manufacturer||'|'||component_type FROM mirv_inv.assets WHERE id='d0000000-0000-4000-8000-000000000005'")" = '|cpu'
# Final-key collisions and transient final/current collisions exclude all disputed groups.
test "$(db_psql -c "SELECT count(*)||':'||string_agg(id::text||'|'||manufacturer||'|'||component_type||'|'||serial_conflict::text||'|'||inventory_conflict::text,',' ORDER BY id) FROM mirv_inv.assets WHERE org_id='b0000000-0000-4000-8000-000000000005'")" = \
  '4:d0000000-0000-4000-8000-000000000021|Acme||false|false,d0000000-0000-4000-8000-000000000022||disk|false|false,d0000000-0000-4000-8000-000000000023|||false|false,d0000000-0000-4000-8000-000000000024|Acme||false|false'
# New duplicates are still rejected, and old legacy flags are intact before fixes.
db_psql <<'SQL' >/dev/null
DO $$ BEGIN
 BEGIN
  INSERT INTO mirv_inv.assets(org_id,name,kind,serial_number) VALUES
   ('b0000000-0000-4000-8000-000000000001','New duplicate serial','server','dup-s');
  RAISE EXCEPTION 'duplicate serial unexpectedly accepted';
 EXCEPTION WHEN SQLSTATE 'M0040' THEN NULL; END;
 BEGIN
  INSERT INTO mirv_inv.assets(org_id,name,kind,inventory_number) VALUES
   ('b0000000-0000-4000-8000-000000000001','New duplicate inventory','pc','dup-i');
  RAISE EXCEPTION 'duplicate inventory unexpectedly accepted';
 EXCEPTION WHEN SQLSTATE 'M0041' THEN NULL; END;
END $$;
SQL
test "$(db_psql -c "SELECT count(*) FROM mirv_inv.assets WHERE org_id='b0000000-0000-4000-8000-000000000001' AND (serial_conflict OR inventory_conflict)")" = 10
# Fix one serial duplicate: the remaining card flag is cleared automatically.
db_psql -c "UPDATE mirv_inv.assets SET serial_number='DUP-S2' WHERE id='c0000000-0000-4000-8000-000000000002'" >/dev/null
test "$(db_psql -c "SELECT count(*) FROM mirv_inv.assets WHERE id IN ('c0000000-0000-4000-8000-000000000001','c0000000-0000-4000-8000-000000000002') AND serial_conflict")" = 0
db_psql <<'SQL' >/dev/null
INSERT INTO mirv_agent.observations(id,org_id,snapshot_id,entity_kind,facts,last_snapshot_id,identity_key,match_state)
 VALUES ('f0000000-0000-4000-8000-000000000011','b0000000-0000-4000-8000-000000000001','e0000000-0000-4000-8000-000000000001','system',
  '{"hostname":"remaining-serial"}','e0000000-0000-4000-8000-000000000001','system','unmatched');
INSERT INTO mirv_agent.observation_identifiers(observation_id,org_id,kind,value_normalized,strength,source_key)
 VALUES ('f0000000-0000-4000-8000-000000000011','b0000000-0000-4000-8000-000000000001','serial','DUP-S','strong','');
SQL
test "$(db_psql -c "SELECT mirv_agent.strong_match_summary('b0000000-0000-4000-8000-000000000001','f0000000-0000-4000-8000-000000000011')->>'state'")" = matched
test "$(db_psql -c "SELECT mirv_agent.strong_match_summary('b0000000-0000-4000-8000-000000000001','f0000000-0000-4000-8000-000000000011')->'asset_ids'->>0")" = 'c0000000-0000-4000-8000-000000000001'
# Fix one inventory duplicate: remaining card clears and matches by inventory number.
db_psql -c "UPDATE mirv_inv.assets SET inventory_number='DUP-I2' WHERE id='c0000000-0000-4000-8000-000000000004'" >/dev/null
test "$(db_psql -c "SELECT count(*) FROM mirv_inv.assets WHERE id IN ('c0000000-0000-4000-8000-000000000003','c0000000-0000-4000-8000-000000000004') AND inventory_conflict")" = 0
db_psql <<'SQL' >/dev/null
INSERT INTO mirv_agent.observations(id,org_id,snapshot_id,entity_kind,facts,last_snapshot_id,identity_key,match_state)
 VALUES ('f0000000-0000-4000-8000-000000000012','b0000000-0000-4000-8000-000000000001','e0000000-0000-4000-8000-000000000001','system',
  '{"hostname":"remaining-inventory"}','e0000000-0000-4000-8000-000000000001','system','unmatched');
INSERT INTO mirv_agent.observation_identifiers(observation_id,org_id,kind,value_normalized,strength,source_key)
 VALUES ('f0000000-0000-4000-8000-000000000012','b0000000-0000-4000-8000-000000000001','inventory_number','DUP-I','strong','');
SQL
test "$(db_psql -c "SELECT mirv_agent.strong_match_summary('b0000000-0000-4000-8000-000000000001','f0000000-0000-4000-8000-000000000012')->>'state'")" = matched
test "$(db_psql -c "SELECT mirv_agent.strong_match_summary('b0000000-0000-4000-8000-000000000001','f0000000-0000-4000-8000-000000000012')->'asset_ids'->>0")" = 'c0000000-0000-4000-8000-000000000003'
# Changing organization, manufacturer and component type/type scope also clears old groups.
db_psql -c "UPDATE mirv_inv.assets SET org_id='b0000000-0000-4000-8000-000000000003' WHERE id='c0000000-0000-4000-8000-000000000008'" >/dev/null
test "$(db_psql -c "SELECT count(*) FROM mirv_inv.assets WHERE id IN ('c0000000-0000-4000-8000-000000000007','c0000000-0000-4000-8000-000000000008') AND serial_conflict")" = 0
db_psql -c "UPDATE mirv_inv.assets SET component_type='disk' WHERE id='c0000000-0000-4000-8000-000000000006'" >/dev/null
test "$(db_psql -c "SELECT count(*) FROM mirv_inv.assets WHERE id IN ('c0000000-0000-4000-8000-000000000005','c0000000-0000-4000-8000-000000000006') AND serial_conflict")" = 0
db_psql -c "UPDATE mirv_inv.assets SET manufacturer='OtherCo' WHERE id='c0000000-0000-4000-8000-000000000010'" >/dev/null
test "$(db_psql -c "SELECT count(*) FROM mirv_inv.assets WHERE id IN ('c0000000-0000-4000-8000-000000000009','c0000000-0000-4000-8000-000000000010') AND serial_conflict")" = 0
# A repeated snapshot of the upgraded legacy PC + SSD matches existing cards without duplicates or conflicts.
db_psql <<'SQL' >/dev/null
DO $$
DECLARE res jsonb; sid uuid; before_count integer; bad integer;
BEGIN
 SELECT count(*) INTO before_count FROM mirv_inv.assets WHERE org_id='b0000000-0000-4000-8000-000000000002';
 res:=mirv_agent.store_snapshot('b0000000-0000-4000-8000-000000000002',NULL,'a0000000-0000-4000-8000-000000000001','offline',
  '99999999-0000-4000-8000-000000000002'::uuid,now(),'1.0.0','',sha256(convert_to('legacy-repeat','UTF8')),
  sha256(convert_to('legacy-repeat','UTF8')),'\x00'::bytea,1,1,'{"warnings":[],"errors":[]}'::jsonb,
  '[{"kind":"system","facts":{"hostname":"legacy-pc","manufacturer":"Example ARM","vendor":"Example ARM"},"identifiers":[{"kind":"serial","value":"LEG-PC","strength":"strong","source_key":""}]},{"kind":"component","facts":{"component":"disk","model":"Legacy SSD","hostname":"legacy-pc"},"identifiers":[{"kind":"serial","value":"LEG-SSD","strength":"strong","source_key":""}]}]'::jsonb);
 sid:=(res->>'snapshot_id')::uuid;
 IF (SELECT count(*) FROM mirv_inv.assets WHERE org_id='b0000000-0000-4000-8000-000000000002')<>before_count THEN
  RAISE EXCEPTION 'repeat snapshot duplicated legacy assets';
 END IF;
 SELECT count(*) INTO bad FROM mirv_agent.observations o
  WHERE o.org_id='b0000000-0000-4000-8000-000000000002' AND o.last_snapshot_id=sid AND o.match_state<>'matched';
 IF bad<>0 THEN RAISE EXCEPTION 'repeat snapshot produced % conflicts',bad; END IF;
END $$;
SQL
echo 'PASS: migrations 049/050 preserve legacy duplicates, recalculate remaining conflict flags, backfill confirmed link facts, exclude disputed final-key groups and keep upgrade/repeat-snapshot safe'
cleanup_identity_upgrade
trap - EXIT
if [[ -n "$prev_exit_trap" ]]; then eval "$prev_exit_trap"; fi
