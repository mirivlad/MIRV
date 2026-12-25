#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
project="mirv-org-upgrade-$$"
old="ghcr.io/mirivlad/mirv:${MIRV_UPGRADE_FROM:-v0.1.0-alpha.1}"
old_schema=2
if [[ "$old" == *:v0.2.1 ]]; then old_schema=14; fi
if [[ "$old" == *:v0.2.2 ]]; then old_schema=15; fi
if [[ "$old" == *:v0.3.0-rc.1 ]]; then old_schema=19; fi
if [[ "$old" == *:v0.3.0 ]]; then old_schema=24; fi
if [[ "$old" == *:v0.4.0-rc.2 ]]; then old_schema=34; fi
if [[ "$old" == *:v0.1.0-alpha.2 ]]; then old_schema=3; fi
new="${MIRV_TEST_IMAGE:-mirv:foundation-smoke}"
export MIRV_IMAGE="$old"
export MIRV_DB_PASSWORD="$(openssl rand -hex 24)"
export MIRV_DB_OWNER_PASSWORD="$(openssl rand -hex 24)"
export MIRV_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
export MIRV_PUBLIC_ORIGIN="http://127.0.0.1:$MIRV_PORT"
export MIRV_BIND=127.0.0.1
dc=(docker compose -p "$project" -f compose.yaml)
mkdir -p .work
backup_dir="$(mktemp -d "$PWD/.work/upgrade.XXXXXX")"
trap 'rm -rf "$backup_dir"; "${dc[@]}" down -v --remove-orphans >/dev/null' EXIT
docker pull "$old"
"${dc[@]}" up --no-build -d --wait --wait-timeout 120
sql() {
 "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db psql -X -h 127.0.0.1 -U mirv_owner -d mirv -v ON_ERROR_STOP=1 -At "$@"
}
test "$(sql -c 'SELECT max(version) FROM public.mirv_schema_migrations')" = "$old_schema"
sql <<'SQL'
INSERT INTO mirv.users(id,username,display_name) VALUES ('10000000-0000-4000-8000-000000000001','legacy','Legacy');
INSERT INTO mirv.organizations(id,name) VALUES
 ('20000000-0000-4000-8000-000000000001','Duplicate'),
 ('20000000-0000-4000-8000-000000000002','Duplicate');
INSERT INTO mirv.memberships(org_id,user_id,role) SELECT id,'10000000-0000-4000-8000-000000000001','owner' FROM mirv.organizations;
INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type) SELECT id,'10000000-0000-4000-8000-000000000001','organization.create','organization' FROM mirv.organizations;
SQL
if [[ "$old_schema" -ge 14 ]]; then
sql <<'SQL'
INSERT INTO mirv_kb.collections(id,org_id,name) VALUES ('30000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','Legacy collection');
INSERT INTO mirv_kb.documents(id,collection_id,title,body,revision) VALUES ('40000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001','Legacy document','Preserve this content',1);
INSERT INTO mirv_kb.revisions(document_id,revision,title,body,actor_id) VALUES ('40000000-0000-4000-8000-000000000001',1,'Legacy document','Preserve this content','10000000-0000-4000-8000-000000000001');
INSERT INTO mirv.users(id,username,display_name) VALUES ('10000000-0000-4000-8000-000000000002','outsider','Outsider');

INSERT INTO mirv_kb.collections(id,custodian_id,name) VALUES ('30000000-0000-4000-8000-000000000002','10000000-0000-4000-8000-000000000001','Legacy detached');
INSERT INTO mirv_kb.documents(id,collection_id,title,body,revision) VALUES ('40000000-0000-4000-8000-000000000002','30000000-0000-4000-8000-000000000002','Detached document','Keep private',1);
INSERT INTO mirv_kb.revisions(document_id,revision,title,body,actor_id) VALUES ('40000000-0000-4000-8000-000000000002',1,'Detached document','Keep private','10000000-0000-4000-8000-000000000001');

SQL
  if [[ "$old_schema" -ge 23 ]]; then
sql <<'SQL'
INSERT INTO mirv_auth.integration_tokens(id,token_hash,user_id,org_id,scope_orgs,label,expires_at)
VALUES ('50000000-0000-4000-8000-000000000001',sha256(convert_to('synthetic-upgrade-token','UTF8')),'10000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001',ARRAY['20000000-0000-4000-8000-000000000001'::uuid],'Legacy integration',NULL);
SQL
  else
sql <<'SQL'
INSERT INTO mirv_auth.integration_tokens(id,token_hash,user_id,org_id,label,expires_at) VALUES ('50000000-0000-4000-8000-000000000001',sha256(convert_to('synthetic-upgrade-token','UTF8')),'10000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','Legacy integration','2099-01-01T00:00:00Z');
SQL
  fi
fi
if [[ "$old_schema" -ge 24 ]]; then
sql <<'SQL'
INSERT INTO mirv_dir.books(id,org_id) VALUES ('60000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001');
INSERT INTO mirv_dir.records(id,book_id,kind,name) VALUES ('70000000-0000-4000-8000-000000000001','60000000-0000-4000-8000-000000000001','location','Existing location');
SQL
fi
if [[ "$old" == *:v0.4.0-rc.2 ]]; then
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db pg_dump -h 127.0.0.1 -U mirv_owner -d mirv -Fc > "$backup_dir/pre-upgrade.dump"
  test -s "$backup_dir/pre-upgrade.dump"
fi
export MIRV_IMAGE="$new"
# Changing the image recreates app and migrate, while preserving the database.
"${dc[@]}" up --no-build --pull never -d --wait --wait-timeout 120
test "$(sql -c 'SELECT max(version) FROM public.mirv_schema_migrations')" = 45
test "$(sql -c "SELECT count(*) FROM mirv.organizations WHERE name='Duplicate' AND archived_at IS NULL")" = 2
test "$(sql -c 'SELECT count(*) FROM mirv.memberships')" = 2
test "$(sql -c 'SELECT count(*) FROM mirv.audit_events')" = 2
test "$(sql -c "SELECT count(*) FROM mirv.organizations WHERE id IN ('20000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000002')")" = 2
test "$(sql -c 'SELECT count(*) FROM mirv_inv.assets')" = 0
test "$(sql -c "SELECT count(*) FROM mirv_agent.schedules WHERE scope_type='global' AND kind='time' AND time_of_day='03:00'")" = 1
test "$(sql -c "SELECT count(*) > 0 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='mirv_agent' AND c.relkind='r'")" = t
test "$(sql -c "SELECT has_function_privilege('mirv_runtime','mirv_agent.agent_auth(bytea)','EXECUTE')")" = t
if [[ "$old_schema" -ge 24 ]]; then
  test "$(sql -c "SELECT name FROM mirv_dir.records WHERE id='70000000-0000-4000-8000-000000000001'")" = 'Existing location'
  test "$(sql -c "SELECT count(*) FROM mirv_auth.integration_tokens WHERE id='50000000-0000-4000-8000-000000000001' AND expires_at IS NULL AND scope_orgs=ARRAY['20000000-0000-4000-8000-000000000001'::uuid]")" = 1
else
  test "$(sql -c 'SELECT count(*) FROM mirv_dir.records')" = 0
fi
if [[ "$old_schema" -ge 14 ]]; then
  test "$(sql -c "SELECT body FROM mirv_kb.documents WHERE id='40000000-0000-4000-8000-000000000001'")" = 'Preserve this content'
  test "$(sql -c 'SELECT count(*) FROM mirv_kb.revisions')" = 2
  test "$(sql -c "SELECT scope_type FROM mirv_kb.collections WHERE id='30000000-0000-4000-8000-000000000002'")" = detached
  test "$(sql -c "SELECT mirv_kb.document_role('10000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000002')")" = owner
  test -z "$(sql -c "SELECT mirv_kb.document_role('10000000-0000-4000-8000-000000000002','40000000-0000-4000-8000-000000000002')")"
  test "$(sql -c "SELECT body FROM mirv_kb.documents WHERE id='40000000-0000-4000-8000-000000000002'")" = 'Keep private'
fi
curl -fsS "$MIRV_PUBLIC_ORIGIN/readyz" >/dev/null
echo "PASS: actual $old upgrade preserves legacy duplicates, identifiers, memberships and audit"
if [[ "$old" == *:v0.4.0-rc.2 ]]; then
  # Forward-only schema: the supported rollback is restoring the pre-upgrade
  # dump and starting the matching old image. Never run an old binary on the
  # newer schema in place.
  "${dc[@]}" stop app migrate >/dev/null
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db psql -X -h 127.0.0.1 -U mirv_owner -d postgres -v ON_ERROR_STOP=1 -c 'DROP DATABASE mirv' >/dev/null
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db psql -X -h 127.0.0.1 -U mirv_owner -d postgres -v ON_ERROR_STOP=1 -c 'CREATE DATABASE mirv OWNER mirv_owner' >/dev/null
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db pg_restore -h 127.0.0.1 -U mirv_owner -d mirv --exit-on-error < "$backup_dir/pre-upgrade.dump"
  export MIRV_IMAGE="$old"
  "${dc[@]}" up --no-build --pull never -d --wait --wait-timeout 120
  test "$(sql -c 'SELECT max(version) FROM public.mirv_schema_migrations')" = 34
  curl -fsS "$MIRV_PUBLIC_ORIGIN/readyz" >/dev/null
  echo "PASS: tested rollback restores the pre-upgrade dump and runs $old on schema 34"
fi
