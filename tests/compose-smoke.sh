#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
project="mirv-smoke-$$"
export MIRV_IMAGE="${MIRV_TEST_IMAGE:-mirv:foundation-smoke}"
export MIRV_DB_PASSWORD="$(openssl rand -hex 24)"
export MIRV_DB_OWNER_PASSWORD="$(openssl rand -hex 24)"
export MIRV_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
export MIRV_PUBLIC_ORIGIN="http://127.0.0.1:$MIRV_PORT"
export MIRV_TEST_ADMIN_PASSWORD="$(openssl rand -hex 24)"
export MIRV_BIND=127.0.0.1
export MIRV_COMMIT="$(git rev-parse HEAD)"
export MIRV_BUILT_AT="${MIRV_BUILT_AT:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
dc=(docker compose -p "$project" -f compose.yaml)
if [[ -z "${MIRV_TEST_IMAGE:-}" ]]; then dc+=(-f compose.dev.yaml); fi
cleanup() { "${dc[@]}" down -v --remove-orphans >/dev/null; }
trap cleanup EXIT
"${dc[@]}" config --quiet
if [[ -z "${MIRV_TEST_IMAGE:-}" ]]; then "${dc[@]}" build app; fi
"${dc[@]}" pull db
"${dc[@]}" up --no-build --pull never -d --wait --wait-timeout 120
addr="$("${dc[@]}" port app 8080)"
base="http://$addr"
curl --fail --silent "$base/healthz" | grep -q '"status":"ok"'
curl --fail --silent "$base/readyz" | grep -q '"status":"ready"'
curl --fail --silent "$base/api/v1/build" | python3 -c 'import json,os,sys; x=json.load(sys.stdin); assert x["commit"]==os.environ["MIRV_COMMIT"]; assert x["built_at"]==os.environ["MIRV_BUILT_AT"]; assert x["repository"]=="https://github.com/mirivlad/MIRV"; assert x["version"]==os.environ.get("MIRV_EXPECT_VERSION","development")'
test "$( "${dc[@]}" exec -T app id -u )" = 65532
echo 'PASS: health, PostgreSQL readiness, build metadata and non-root user'
printf '{"username":"rootadmin","password":"%s"}' "$MIRV_TEST_ADMIN_PASSWORD" | "${dc[@]}" run --rm --no-deps -T migrate bootstrap
if printf '{"username":"another","password":"%s"}' "$MIRV_TEST_ADMIN_PASSWORD" | "${dc[@]}" run --rm --no-deps -T migrate bootstrap; then echo 'Second bootstrap unexpectedly succeeded' >&2; exit 1; fi
source tests/schema-smoke.sh
export MIRV_TEST_BASE="$base"
python3 tests/identity-smoke.py
node tests/web-smoke.mjs
owner_sql -c 'CREATE TABLE mirv.test_unhandled_dependency (org_id uuid REFERENCES mirv.organizations(id) ON DELETE CASCADE)'
owner_sql -c "INSERT INTO mirv.test_unhandled_dependency SELECT id FROM mirv.organizations WHERE name='Test organization'"
python3 tests/purge-dependency-smoke.py
test "$(owner_sql -c 'SELECT count(*) FROM mirv.test_unhandled_dependency')" = 1
owner_sql -c 'DROP TABLE mirv.test_unhandled_dependency'
test "$(owner_sql -c "SELECT count(*) FROM mirv.audit_events WHERE action='organization.create'")" = 5
test "$(owner_sql -c 'SELECT count(*) FROM mirv_auth.organization_purges')" = 3
test "$(owner_sql -c "SELECT count(*) FROM mirv.audit_events WHERE action LIKE 'organization.purge.%'")" = 3
test "$(owner_sql -c 'SELECT count(*) FROM mirv.organizations o JOIN mirv_auth.organization_purges p ON o.id=p.org_id')" = 0
test "$(owner_sql -c 'SELECT count(*) FROM mirv.memberships m JOIN mirv_auth.organization_purges p ON m.org_id=p.org_id')" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_auth.org_requests r JOIN mirv_auth.organization_purges p ON r.org_id=p.org_id WHERE r.name<>''")" = 0
test "$(owner_sql -c 'SELECT count(*) FROM mirv.users')" = 5
test "$(runtime_sql -c "SELECT has_table_privilege(current_user,'mirv_auth.organization_purges','SELECT')")" = f
echo 'PASS: physical organization removal, users retained, audit and replay tombstones preserved'
test "$(runtime_sql -c "SELECT has_table_privilege(current_user,'mirv_auth.credentials','SELECT')")" = f
test "$(runtime_sql -c "SELECT has_table_privilege(current_user,'mirv_auth.sessions','SELECT')")" = f
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp(),attempts=30"
test "$(runtime_sql -c 'SELECT mirv_auth.consume_login_budget()')" = f
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
test "$(runtime_sql -c 'SELECT mirv_auth.consume_login_budget()')" = t
echo 'PASS: identity table privileges, organization audit and persistent login budget'
# The existing identity/browser tests leave two active organizations.
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
owner_sql -c "INSERT INTO mirv_auth.credentials(user_id,password_hash) SELECT u.id,c.password_hash FROM mirv.users u CROSS JOIN mirv_auth.credentials c JOIN mirv.users a ON a.id=c.user_id WHERE u.username='bob' AND a.username='rootadmin'"
owner_sql -c "INSERT INTO mirv.memberships(org_id,user_id,role) SELECT o.id,u.id,'viewer' FROM mirv.organizations o CROSS JOIN mirv.users u WHERE o.name='Browser test organization' AND u.username='bob'"
python3 tests/runbooks-smoke.py
test "$(owner_sql -c 'SELECT count(*) FROM mirv_kb.attachments')" = 0
test "$(runtime_sql -c "SELECT has_table_privilege(current_user,'mirv_kb.attachments','SELECT')")" = f
test "$(owner_sql -c 'SELECT count(*) FROM mirv_kb.documents')" = 0
test "$(owner_sql -c 'SELECT count(*) FROM mirv_kb.revisions')" = 0
test "$(runtime_sql -c "SELECT has_table_privilege(current_user,'mirv_kb.documents','SELECT')")" = f
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
python3 tests/accounts-acl-smoke.py
python3 tests/templates-smoke.py
test "$(owner_sql -c 'SELECT count(*) FROM mirv_inv.assets')" = 0
test "$(owner_sql -c 'SELECT count(*) FROM mirv_inv.history')" = 0
test "$(owner_sql -c 'SELECT count(*) FROM mirv_inv.links')" = 0
test "$(owner_sql -c 'SELECT count(*)>0 FROM mirv_inv.requests')" = t
test "$(owner_sql -c "SELECT has_function_privilege('mirv_runtime','mirv_inv.asset_json(uuid)','EXECUTE') OR has_function_privilege('mirv_runtime','mirv_inv.append_history(uuid,uuid,text)','EXECUTE') OR has_function_privilege('mirv_runtime','mirv_inv.write_base(bytea,uuid,uuid,text,integer,text,jsonb)','EXECUTE') OR has_function_privilege('mirv_runtime','mirv_inv.record_lifecycle(uuid,uuid,text,jsonb)','EXECUTE')")" = f
echo 'PASS: no orphan Inventory records after purge, request tombstones and private helper privileges'
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
python3 tests/mcp-smoke.py
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
python3 tests/standalone-smoke.py
test "$(runtime_sql -c "SELECT has_table_privilege(current_user,'mirv_kb.outside_events','SELECT')")" = f
test "$(owner_sql -c "SELECT count(*) FROM mirv_kb.outside_events WHERE action='runbooks.collection.create_shared'")" = 2
if [[ "${MIRV_FIREFOX_SMOKE:-0}" = 1 ]]; then
 owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
 node web/firefox-smoke.mjs
fi
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
node web/inventory-smoke.mjs
if [[ "${MIRV_FIREFOX_SMOKE:-0}" = 1 ]]; then
 owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
 MIRV_INVENTORY_ENGINE=firefox node web/inventory-smoke.mjs
fi
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
node web/inventory-lifecycle-smoke.mjs
if [[ "${MIRV_FIREFOX_SMOKE:-0}" = 1 ]]; then
 owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
 MIRV_INVENTORY_ENGINE=firefox node web/inventory-lifecycle-smoke.mjs
fi
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
node web/stock-smoke.mjs
if [[ "${MIRV_FIREFOX_SMOKE:-0}" = 1 ]]; then
 owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
 MIRV_INVENTORY_ENGINE=firefox node web/stock-smoke.mjs
fi
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
node web/inventory-transfer-smoke.mjs
if [[ "${MIRV_FIREFOX_SMOKE:-0}" = 1 ]]; then
 owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
 MIRV_INVENTORY_ENGINE=firefox node web/inventory-transfer-smoke.mjs
fi
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
node web/inventory-software-smoke.mjs
if [[ "${MIRV_FIREFOX_SMOKE:-0}" = 1 ]]; then
 owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
 MIRV_INVENTORY_ENGINE=firefox node web/inventory-software-smoke.mjs
fi
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
node web/inventory-exchange-smoke.mjs
if [[ "${MIRV_FIREFOX_SMOKE:-0}" = 1 ]]; then
 owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
 MIRV_INVENTORY_ENGINE=firefox node web/inventory-exchange-smoke.mjs
fi
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
node web/inventory-links-smoke.mjs
if [[ "${MIRV_FIREFOX_SMOKE:-0}" = 1 ]]; then
 owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
 MIRV_INVENTORY_ENGINE=firefox node web/inventory-links-smoke.mjs
fi
source tests/restore-smoke.sh
"${dc[@]}" stop db
test "$(curl --silent --output /dev/null --write-out '%{http_code}' "$base/readyz")" = 503
test "$(curl --silent --output /dev/null --write-out '%{http_code}' "$base/healthz")" = 200
echo 'PASS: isolated database outage'
"${dc[@]}" start db
for i in $(seq 1 30); do
  if curl --fail --silent "$base/readyz" >/dev/null; then
    echo 'PASS: database recovery'
    exit 0
  fi
  sleep 1
done
echo 'FAIL: database did not recover' >&2
exit 1
