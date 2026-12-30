#!/usr/bin/env bash
# Sourced by compose-smoke.sh with dc/env ready. Builds an isolated schema-055
# (0.5.2) database with legacy Inventory/Agent data, applies migrations 056-058 via
# the new image and verifies preservation plus the new PC acceptance service.
set -euo pipefail
tmpdb="mirv_pc_upgrade_$$"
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
cleanup_upgrade() { admin_psql -c "DROP DATABASE IF EXISTS $tmpdb WITH (FORCE)" >/dev/null 2>&1 || true; }
trap 'cleanup_upgrade; if declare -F cleanup >/dev/null 2>&1; then cleanup; fi' EXIT
for f in cmd/mirv/migrations/*.sql; do
  case "$f" in
    *056_inventory_pc_adoption.sql|*057_inventory_pc_review_fixes.sql|*058_inventory_pc_identity_fixes.sql|*059_agent_linux_memory_facts.sql) continue ;;
  esac
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
    psql -X -q -h 127.0.0.1 -U mirv_owner -d "$tmpdb" -v ON_ERROR_STOP=1 < "$f"
done
# Record migration history for the already applied 001-055 schema so the new
# migration service can apply 056-058 and verify exact checksums.
db_psql <<'SQLMETA' >/dev/null
CREATE TABLE public.mirv_schema_migrations (version integer PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now());
REVOKE ALL ON public.mirv_schema_migrations FROM PUBLIC;
GRANT SELECT ON public.mirv_schema_migrations TO mirv_runtime;
SQLMETA
python3 - > ".work/agent-pc-upgrade-migrations-$$.sql" <<'PYGEN'
from pathlib import Path
import hashlib
for i, path in enumerate(sorted(Path('cmd/mirv/migrations').glob('[0-9][0-9][0-9]_*.sql')), 1):
    if i > 55:
        break
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    print("INSERT INTO public.mirv_schema_migrations(version,checksum) VALUES (%d,'%s');" % (i, digest))
PYGEN
"${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
  psql -X -q -h 127.0.0.1 -U mirv_owner -d "$tmpdb" -v ON_ERROR_STOP=1 < ".work/agent-pc-upgrade-migrations-$$.sql"
rm -f ".work/agent-pc-upgrade-migrations-$$.sql"
test "$(db_psql -c 'SELECT max(version) FROM public.mirv_schema_migrations')" = 55
db_psql <<'SQL'
INSERT INTO mirv.users(id,username,display_name) VALUES
 ('a8000000-0000-4000-8000-000000000001','legacy-pc-owner','Legacy PC Owner');
INSERT INTO mirv_auth.credentials(user_id,password_hash) VALUES
 ('a8000000-0000-4000-8000-000000000001','legacy-fixture-hash');
INSERT INTO mirv.organizations(id,name) VALUES
 ('b8000000-0000-4000-8000-000000000001','Legacy 0.5.2 PC org');
INSERT INTO mirv.memberships(org_id,user_id,role) VALUES
 ('b8000000-0000-4000-8000-000000000001','a8000000-0000-4000-8000-000000000001','owner');
INSERT INTO mirv_dir.books(id,org_id) VALUES
 ('c8000000-0000-4000-8000-000000000001','b8000000-0000-4000-8000-000000000001');
INSERT INTO mirv_dir.records(id,book_id,kind,name) VALUES
 ('d8000000-0000-4000-8000-000000000001','c8000000-0000-4000-8000-000000000001','department','Legacy IT'),
 ('d8000000-0000-4000-8000-000000000002','c8000000-0000-4000-8000-000000000001','location','Legacy Office'),
 ('d8000000-0000-4000-8000-000000000003','c8000000-0000-4000-8000-000000000001','staff','Legacy Employee');
INSERT INTO mirv_inv.assets(id,org_id,name,kind,inventory_number,serial_number,manufacturer,origin,dir_book_id,department_id,location_id,user_id,responsible_id)
VALUES ('e8000000-0000-4000-8000-000000000001','b8000000-0000-4000-8000-000000000001','Manual legacy PC','pc','LEG-001','LEG-SER-001','Legacy','', 'c8000000-0000-4000-8000-000000000001','d8000000-0000-4000-8000-000000000001','d8000000-0000-4000-8000-000000000002','d8000000-0000-4000-8000-000000000003','d8000000-0000-4000-8000-000000000003');
INSERT INTO mirv_inv.assets(id,org_id,name,kind,component_type,parent_id,inventory_number,serial_number,manufacturer,origin)
VALUES ('e8000000-0000-4000-8000-000000000002','b8000000-0000-4000-8000-000000000001','Legacy monitor card','component','monitor','e8000000-0000-4000-8000-000000000001','','MON-LEG-1','Legacy','primary_inventory');
INSERT INTO mirv_inv.assets(id,org_id,name,kind)
VALUES ('e8000000-0000-4000-8000-000000000003','b8000000-0000-4000-8000-000000000001','Legacy software','software');
INSERT INTO mirv_inv.links(asset_id,target_asset_id,created_by)
VALUES ('e8000000-0000-4000-8000-000000000001','e8000000-0000-4000-8000-000000000003','a8000000-0000-4000-8000-000000000001');
SELECT mirv_inv.append_history('e8000000-0000-4000-8000-000000000001','a8000000-0000-4000-8000-000000000001','create');
SELECT mirv_inv.append_history('e8000000-0000-4000-8000-000000000002','a8000000-0000-4000-8000-000000000001','create');
INSERT INTO mirv_inv.stock_items(id,org_id,name,unit) VALUES
 ('f8000000-0000-4000-8000-000000000001','b8000000-0000-4000-8000-000000000001','Legacy cable','piece');
INSERT INTO mirv_inv.stock_lots(item_id,received_on,quantity,initial_quantity) VALUES
 ('f8000000-0000-4000-8000-000000000001','2026-12-01',5,5);
INSERT INTO mirv_agent.registration_keys(id,org_id,key_kind,label,digest,created_by,used_count) VALUES
 ('98000000-0000-4000-8000-000000000001','b8000000-0000-4000-8000-000000000001','org','Legacy key',decode(repeat('11',32),'hex'),'a8000000-0000-4000-8000-000000000001',1);
INSERT INTO mirv_agent.agents(id,org_id,created_by_key_id,hostname,os,arch,agent_version)
VALUES ('91000000-0000-4000-8000-000000000099','b8000000-0000-4000-8000-000000000001','98000000-0000-4000-8000-000000000001','legacy-pc','linux','amd64','0.5.2');
INSERT INTO mirv_agent.agent_credentials(id,org_id,agent_id,digest)
VALUES ('92000000-0000-4000-8000-000000000099','b8000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000099',decode(repeat('22',32),'hex'));
INSERT INTO mirv_agent.snapshots(id,org_id,agent_id,source,sample_id,content_sha256,state_sha256,payload,payload_bytes,uncompressed_bytes,collected_at,agent_version,summary)
VALUES ('93000000-0000-4000-8000-000000000099','b8000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000099','agent','94000000-0000-4000-8000-000000000099',decode(repeat('33',32),'hex'),decode(repeat('44',32),'hex'),convert_to('{}','UTF8'),2,2,'2026-12-30T02:50:00Z','0.5.2','{"host":{"hostname":"legacy-discovered"}}');
INSERT INTO mirv_agent.observations(id,org_id,agent_id,snapshot_id,last_snapshot_id,entity_kind,facts,identity_key,match_state,manual_action,primary_adopted_at) VALUES
 ('f8000000-0000-4000-8000-000000000001','b8000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000099','93000000-0000-4000-8000-000000000099','93000000-0000-4000-8000-000000000099','system',
  '{"hostname":"legacy-discovered","os":"Debian GNU/Linux","memory_total_bytes":17179869184,"memory_modules":0,"manufacturer":"Legacy"}','system','unmatched','',NULL),
 ('f8000000-0000-4000-8000-000000000002','b8000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000099','93000000-0000-4000-8000-000000000099','93000000-0000-4000-8000-000000000099','component',
  '{"component":"disk","model":"Legacy SSD","serial_number":"LEG-SSD-1"}','component:serial:LEG-SSD-1','unmatched','',NULL),
 ('f8000000-0000-4000-8000-000000000003','b8000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000099','93000000-0000-4000-8000-000000000099','93000000-0000-4000-8000-000000000099','component',
  '{"component":"nic","name":"veth1234","mac":"aa:bb:cc:dd:ee:01","virtual":true}','component:nat:veth','unmatched','',NULL),
 ('f8000000-0000-4000-8000-000000000004','b8000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000099','93000000-0000-4000-8000-000000000099','93000000-0000-4000-8000-000000000099','component',
  '{"component":"monitor","model":"24EA53","serial_number":"MON-LEG-1"}','component:serial:MON-LEG-1','matched','created',NULL);
UPDATE mirv_agent.observations SET primary_adopted_at=clock_timestamp() WHERE id='f8000000-0000-4000-8000-000000000004';
INSERT INTO mirv_agent.observation_identifiers(observation_id,org_id,kind,value_normalized,strength,source_key) VALUES
 ('f8000000-0000-4000-8000-000000000001','b8000000-0000-4000-8000-000000000001','hostname','legacy-discovered','weak','host.hostname'),
 ('f8000000-0000-4000-8000-000000000002','b8000000-0000-4000-8000-000000000001','serial','LEG-SSD-1','strong','sections.disks.serial_number'),
 ('f8000000-0000-4000-8000-000000000003','b8000000-0000-4000-8000-000000000001','mac','aabbccddee01','weak','sections.nics.mac'),
 ('f8000000-0000-4000-8000-000000000004','b8000000-0000-4000-8000-000000000001','serial','MON-LEG-1','strong','sections.monitors.serial_number');
INSERT INTO mirv_agent.observation_assets(org_id,observation_id,asset_id,match_type,evidence) VALUES
 ('b8000000-0000-4000-8000-000000000001','f8000000-0000-4000-8000-000000000004','e8000000-0000-4000-8000-000000000002','manual','{"reason":"legacy"}'),
 ('b8000000-0000-4000-8000-000000000001','f8000000-0000-4000-8000-000000000003','e8000000-0000-4000-8000-000000000001','auto_strong','{"reason":"legacy_virtual"}');
INSERT INTO mirv_agent.stock_suggestions(org_id,observation_id,serial_normalized,details) VALUES
 ('b8000000-0000-4000-8000-000000000001','f8000000-0000-4000-8000-000000000003','aabbccddee01','{"reason":"legacy_virtual"}');
INSERT INTO mirv_agent.agent_policies(org_id,auto_create_unrecorded,retention_days,version,updated_by) VALUES
 ('b8000000-0000-4000-8000-000000000001',false,45,1,'a8000000-0000-4000-8000-000000000001');
INSERT INTO mirv_auth.sessions(token_hash,user_id,expires_at) VALUES
 (sha256(convert_to('upgrade-session','UTF8')),'a8000000-0000-4000-8000-000000000001',now()+interval '1 hour');
SQL

# Apply migrations 056-058 with the new image against the populated schema-055 DB.
"${dc[@]}" run --rm --no-deps -e MIRV_DB_NAME="$tmpdb" migrate >/dev/null
test "$(db_psql -c 'SELECT max(version) FROM public.mirv_schema_migrations')" = 59
test "$(db_psql -c 'SELECT count(*) FROM mirv_inv.assets')" = 3
test "$(db_psql -c 'SELECT count(*) FROM mirv_inv.history')" = 2
test "$(db_psql -c "SELECT count(*) FROM mirv_inv.links WHERE asset_id='e8000000-0000-4000-8000-000000000001' AND target_asset_id='e8000000-0000-4000-8000-000000000003'")" = 1
test "$(db_psql -c "SELECT name||'|'||inventory_number FROM mirv_inv.assets WHERE id='e8000000-0000-4000-8000-000000000001'")" = 'Manual legacy PC|LEG-001'
test "$(db_psql -c 'SELECT count(*) FROM mirv_inv.stock_lots')" = 1
test "$(db_psql -c "SELECT retention_days FROM mirv_agent.agent_policies WHERE org_id='b8000000-0000-4000-8000-000000000001'")" = 45
test "$(db_psql -c "SELECT count(*) FROM mirv_agent.snapshots WHERE id='93000000-0000-4000-8000-000000000099'")" = 1
test "$(db_psql -c "SELECT manual_action FROM mirv_agent.observations WHERE id='f8000000-0000-4000-8000-000000000003'")" = ignored
test "$(db_psql -c "SELECT status FROM mirv_agent.stock_suggestions WHERE observation_id='f8000000-0000-4000-8000-000000000003'")" = stale
test "$(db_psql -c "SELECT count(*) FROM mirv_agent.observation_assets WHERE observation_id='f8000000-0000-4000-8000-000000000003' AND removed_at IS NULL")" = 0
test "$(db_psql -c "SELECT count(*) FROM mirv_agent.observation_assets WHERE observation_id='f8000000-0000-4000-8000-000000000004' AND removed_at IS NULL")" = 1
# New system service sees the legacy PC with its real disk and peripheral, without the virtual NIC.
systems_json="$(runtime_psql -c "SELECT mirv_agent.discovered_systems(sha256(convert_to('upgrade-session','UTF8')),'b8000000-0000-4000-8000-000000000001','','',0)")"
obs_id="$(db_psql -c "SELECT ('$systems_json'::jsonb)->0->>'id'")"
test "$(db_psql -c "SELECT (('$systems_json'::jsonb)->0->>'has_strong_id')::text")" = false
test "$(db_psql -c "SELECT (('$systems_json'::jsonb)->0->>'component_count')::int")" = 1
test "$(db_psql -c "SELECT (('$systems_json'::jsonb)->0->>'peripheral_count')::int")" = 1
preview_json="$(runtime_psql -c "SELECT mirv_agent.discovered_adoption_preview(sha256(convert_to('upgrade-session','UTF8')),'$obs_id'::uuid,NULL)")"
test "$(db_psql -c "SELECT (('$preview_json'::jsonb)->>'can_create')::text")" = true
test "$(db_psql -c "SELECT jsonb_array_length(('$preview_json'::jsonb)->'components')")" = 1
test "$(db_psql -c "SELECT jsonb_array_length(('$preview_json'::jsonb)->'peripherals')")" = 1
mon_obs="$(db_psql -c "SELECT ('$preview_json'::jsonb)->'peripherals'->0->>'observation_id'")"
test -n "$mon_obs"
periph_payload="[{\"observation_id\":\"$mon_obs\",\"include\":true,\"inventory_number\":null,\"asset_id\":null}]"
# Accept the legacy system in one operation with directory references and verify no virtual junk card.
adopt_json="$(runtime_psql -c "SELECT mirv_agent.discovered_adopt(sha256(convert_to('upgrade-session','UTF8')),'$obs_id'::uuid,NULL,'{\"name\":\"Upgraded PC\",\"kind\":\"pc\",\"inventory_number\":\"UPG-001\",\"accounting\":\"booked\",\"department_id\":\"d8000000-0000-4000-8000-000000000001\",\"location_id\":\"d8000000-0000-4000-8000-000000000002\",\"user_id\":\"d8000000-0000-4000-8000-000000000003\",\"responsible_id\":\"d8000000-0000-4000-8000-000000000003\"}'::jsonb,'$periph_payload'::jsonb,'upgrade-adopt-001',1)")"
new_asset="$(db_psql -c "SELECT '$adopt_json'::jsonb->>'asset_id'")"
test -n "$new_asset"
test "$(db_psql -c "SELECT name||'|'||inventory_number||'|'||accounting FROM mirv_inv.assets WHERE id='$new_asset'::uuid")" = 'Upgraded PC|UPG-001|booked'
test "$(db_psql -c "SELECT (mirv_inv.asset_json('$new_asset'::uuid)->>'user_name')||'|'||(mirv_inv.asset_json('$new_asset'::uuid)->>'department_name')||'|'||(mirv_inv.asset_json('$new_asset'::uuid)->>'location_name')")" = 'Legacy Employee|Legacy IT|Legacy Office'
test "$(db_psql -c "SELECT count(*) FROM mirv_inv.assets WHERE parent_id='$new_asset'::uuid AND kind='component' AND component_type='disk' AND serial_number='LEG-SSD-1'")" = 1
test "$(db_psql -c "SELECT count(*) FROM mirv_inv.assets WHERE org_id='b8000000-0000-4000-8000-000000000001' AND serial_number='AABBCCDDEE01'")" = 0
test "$(db_psql -c "SELECT name||'|'||serial_number FROM mirv_inv.assets WHERE id='e8000000-0000-4000-8000-000000000001'")" = 'Manual legacy PC|LEG-SER-001'
test "$(db_psql -c "SELECT name||'|'||kind||'|'||component_type FROM mirv_inv.assets WHERE id='e8000000-0000-4000-8000-000000000002'")" = 'Legacy monitor card|component|monitor'
test "$(db_psql -c "SELECT ('$adopt_json'::jsonb)->'peripherals'->0->>'asset_id'")" = 'e8000000-0000-4000-8000-000000000002'
test "$(db_psql -c "SELECT ('$adopt_json'::jsonb)->'peripherals'->0->>'status'")" = reused
test "$(db_psql -c "SELECT count(*) FROM mirv_inv.links WHERE asset_id='$new_asset'::uuid AND target_asset_id='e8000000-0000-4000-8000-000000000002'::uuid")" = 1
ctx_json="$(runtime_psql -c "SELECT mirv_inv.asset_agent_context(sha256(convert_to('upgrade-session','UTF8')),'$new_asset'::uuid)")"
test "$(db_psql -c "SELECT ('$ctx_json'::jsonb)->'connected_peripherals'->0->>'id'")" = 'e8000000-0000-4000-8000-000000000002'
echo 'PASS: schema-055 (0.5.2) database upgrade preserves legacy data, removes virtual NICs, reuses legacy monitor and adopts legacy PC via new service'
cleanup_upgrade
trap - EXIT
if [[ -n "$prev_exit_trap" ]]; then eval "$prev_exit_trap"; fi
