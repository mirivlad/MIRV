#!/usr/bin/env bash
# Verify migration 049 preserves legacy Inventory duplicate identifiers and flags
# them for standard edit resolution. Run from compose-smoke.sh with dc/env ready.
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
trap 'admin_psql -c "DROP DATABASE IF EXISTS $tmpdb WITH (FORCE)" >/dev/null 2>&1 || true' EXIT
for f in cmd/mirv/migrations/*.sql; do
  case "$f" in
    *049_inventory_identity_uniqueness.sql) continue ;;
  esac
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
    psql -X -q -h 127.0.0.1 -U mirv_owner -d "$tmpdb" -v ON_ERROR_STOP=1 < "$f"
done
test "$(db_psql -c 'SELECT count(*) FROM mirv_inv.assets')" = 0
db_psql <<'SQL' >/dev/null
INSERT INTO mirv.users(id,username,display_name) VALUES
 ('a0000000-0000-4000-8000-000000000001','legacy-identity','Legacy identity');
INSERT INTO mirv.organizations(id,name) VALUES
 ('b0000000-0000-4000-8000-000000000001','Legacy duplicates');
INSERT INTO mirv.memberships(org_id,user_id,role) VALUES
 ('b0000000-0000-4000-8000-000000000001','a0000000-0000-4000-8000-000000000001','owner');
INSERT INTO mirv_inv.assets(id,org_id,name,kind,inventory_number,serial_number) VALUES
 ('c0000000-0000-4000-8000-000000000001','b0000000-0000-4000-8000-000000000001','Legacy host 1','server','INV-DUP','DUP-1'),
 ('c0000000-0000-4000-8000-000000000002','b0000000-0000-4000-8000-000000000001','Legacy host 2','server','INV-DUP','DUP-1'),
 ('c0000000-0000-4000-8000-000000000003','b0000000-0000-4000-8000-000000000001','Legacy pc','pc','INV-DUP','OTHER-1'),
 ('c0000000-0000-4000-8000-000000000004','b0000000-0000-4000-8000-000000000001','Legacy component 1','component','INV-C1','COMP-1'),
 ('c0000000-0000-4000-8000-000000000005','b0000000-0000-4000-8000-000000000001','Legacy component 2','component','INV-C2','COMP-1');
SQL
"${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
  psql -X -q -h 127.0.0.1 -U mirv_owner -d "$tmpdb" -v ON_ERROR_STOP=1 < cmd/mirv/migrations/049_inventory_identity_uniqueness.sql
test "$(db_psql -c 'SELECT count(*) FROM mirv_inv.assets')" = 5
test "$(db_psql -c "SELECT string_agg(name||':'||serial_conflict::text||':'||inventory_conflict::text,',' ORDER BY id) FROM mirv_inv.assets")" = \
  'Legacy host 1:true:true,Legacy host 2:true:true,Legacy pc:false:true,Legacy component 1:true:false,Legacy component 2:true:false'
test "$(db_psql -c "SELECT count(*) FROM mirv_inv.assets WHERE serial_number<>'' AND serial_conflict")" = 4
test "$(db_psql -c "SELECT count(*) FROM pg_indexes WHERE schemaname='mirv_inv' AND indexname IN ('inv_assets_serial_unique','inv_assets_inventory_unique')")" = 2
db_psql <<'SQL' >/dev/null
DO $$ BEGIN
  BEGIN
    INSERT INTO mirv_inv.assets(org_id,name,kind,serial_number) VALUES
     ('b0000000-0000-4000-8000-000000000001','New duplicate serial','server','dup-1');
    RAISE EXCEPTION 'duplicate serial unexpectedly accepted';
  EXCEPTION WHEN SQLSTATE 'M0040' THEN NULL; END;
  BEGIN
    INSERT INTO mirv_inv.assets(org_id,name,kind,inventory_number) VALUES
     ('b0000000-0000-4000-8000-000000000001','New duplicate inventory','pc','inv-dup');
    RAISE EXCEPTION 'duplicate inventory unexpectedly accepted';
  EXCEPTION WHEN SQLSTATE 'M0041' THEN NULL; END;
END $$;
UPDATE mirv_inv.assets SET serial_number='DUP-NEW',inventory_number='INV-NEW' WHERE name='Legacy host 2';
UPDATE mirv_inv.assets SET name='Legacy host 1 edited' WHERE name='Legacy host 1';
UPDATE mirv_inv.assets SET inventory_number='INV-NEW-PC' WHERE name='Legacy pc';
UPDATE mirv_inv.assets SET name='Legacy host 1 edited again' WHERE name='Legacy host 1 edited';
SQL
test "$(db_psql -c "SELECT string_agg(name||':'||serial_conflict::text||':'||inventory_conflict::text,',' ORDER BY id) FROM mirv_inv.assets WHERE id<'c0000000-0000-4000-8000-000000000004'")" = \
  'Legacy host 1 edited again:false:false,Legacy host 2:false:false,Legacy pc:false:false'
test "$(db_psql -c "SELECT count(*) FROM mirv_inv.assets WHERE serial_conflict OR inventory_conflict")" = 2
echo 'PASS: migration 049 preserves legacy duplicate identities, flags conflicts and allows standard edit resolution'
