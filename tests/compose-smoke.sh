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
export MIRV_COMMIT="${MIRV_COMMIT:-$(git rev-parse HEAD)}"
export MIRV_BUILT_AT="${MIRV_BUILT_AT:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
dc=(docker compose -p "$project" -f compose.yaml)
if [[ -z "${MIRV_TEST_IMAGE:-}" ]]; then dc+=(-f compose.dev.yaml); fi
cleanup() { rm -f "$PWD/.work/agent-smoke.json"; "${dc[@]}" down -v --remove-orphans >/dev/null; }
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
if [[ -n "${MIRV_EXPECT_AGENT_MANIFEST:-}" ]]; then
  python3 tests/agent-release-image-smoke.py "$base" "$MIRV_EXPECT_AGENT_MANIFEST"
  if [[ "${MIRV_AGENT_RELEASE_ONLY:-0}" = 1 ]]; then
    exit 0
  fi
fi
printf '{"username":"rootadmin","password":"%s"}' "$MIRV_TEST_ADMIN_PASSWORD" | "${dc[@]}" run --rm --no-deps -T migrate bootstrap
if printf '{"username":"another","password":"%s"}' "$MIRV_TEST_ADMIN_PASSWORD" | "${dc[@]}" run --rm --no-deps -T migrate bootstrap; then echo 'Second bootstrap unexpectedly succeeded' >&2; exit 1; fi
# The app worker materializes scheduled inventory requests every 30 seconds
# as mirv_runtime. Pause scheduler_tick() so deterministic scheduler and
# enrollment/request assertions are not raced by background ticks.
"${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db \
  psql -X -q -h 127.0.0.1 -U mirv_owner -d mirv -v ON_ERROR_STOP=1 \
  -c "REVOKE EXECUTE ON FUNCTION mirv_agent.scheduler_tick(timestamptz) FROM mirv_runtime"
source tests/schema-smoke.sh
source tests/inventory_identity_upgrade.sh
source tests/agent_pc_upgrade.sh
source tests/agent_pc_review_upgrade.sh
source tests/agent_pc_review_058_upgrade.sh
source tests/agent_memory_upgrade.sh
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
owner_sql <<'SQL'
BEGIN;
INSERT INTO mirv.organizations(id,name) VALUES ('30000000-0000-4000-8000-000000000316','MCP conflict fixture');
INSERT INTO mirv.memberships(org_id,user_id,role)
 SELECT '30000000-0000-4000-8000-000000000316',id,'owner' FROM mirv.users WHERE username='rootadmin';
ALTER TABLE mirv_inv.assets DISABLE TRIGGER inventory_identity_guard;
INSERT INTO mirv_inv.assets(id,org_id,name,kind,manufacturer,serial_number,inventory_number,serial_conflict,inventory_conflict) VALUES
 ('30000000-0000-4000-8000-000000000317','30000000-0000-4000-8000-000000000316','Conflict card A','server','Acme','CONF-S','CONF-I',true,true),
 ('30000000-0000-4000-8000-000000000318','30000000-0000-4000-8000-000000000316','Conflict card B','server','Acme','CONF-S','CONF-I',true,true);
COMMIT;
SQL
owner_sql -c "ALTER TABLE mirv_inv.assets ENABLE TRIGGER inventory_identity_guard"
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
python3 tests/mcp-smoke.py
test "$(owner_sql -c "SELECT count(*) FROM mirv.organizations WHERE id='30000000-0000-4000-8000-000000000316'")" = 0
test "$(owner_sql -c "SELECT count(DISTINCT action) FROM mirv_auth.integration_audit WHERE action LIKE 'mcp.inventory.%'")" -ge 14
echo 'PASS: Inventory MCP actions audited, conflict fixture purged'
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
python3 tests/mcp-stock-smoke.py
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
python3 tests/mcp-runbooks-smoke.py
test "$(owner_sql -c "SELECT count(DISTINCT action) FROM mirv_auth.integration_audit WHERE action LIKE 'mcp.collection.%'")" -ge 4
test "$(owner_sql -c "SELECT count(DISTINCT action) FROM mirv_auth.integration_audit WHERE action LIKE 'mcp.document.%'")" -ge 3
test "$(owner_sql -c "SELECT count(DISTINCT action) FROM mirv_auth.integration_audit WHERE action IN ('mcp.templates','mcp.template.write','mcp.attachments','mcp.attachment','mcp.attachment.upload','mcp.attachment.delete')")" -ge 6
test "$(owner_sql -c "SELECT count(*) FROM mirv_auth.integration_audit WHERE action='mcp.collection.move' AND org_id IS NULL")" -ge 5
test "$(owner_sql -c "SELECT count(DISTINCT org_id) FROM mirv_auth.integration_audit WHERE action='mcp.collection.move' AND org_id IS NOT NULL")" -ge 2
test "$(owner_sql -c "SELECT count(*) FROM mirv_auth.integration_audit WHERE action='mcp.attachment.delete' AND org_id IS NOT NULL")" -ge 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_auth.integration_audit WHERE action='mcp.attachment.delete' AND org_id IS NULL")" -ge 1
test "$(owner_sql -c "SELECT count(*) FROM mirv.audit_events WHERE action='runbooks.attachment.delete'")" -ge 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_kb.outside_events WHERE action='runbooks.attachment.delete'")" -ge 1
echo 'PASS: Runbooks MCP lifecycle, templates, attachments, revisions, scopes, moves and audit'
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
python3 tests/standalone-smoke.py
test "$(runtime_sql -c "SELECT has_table_privilege(current_user,'mirv_kb.outside_events','SELECT')")" = f
test "$(owner_sql -c "SELECT count(*) FROM mirv_kb.outside_events WHERE action='runbooks.collection.create_shared'")" = 3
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
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
owner_sql -c "DELETE FROM mirv_agent.agent_rate_limits"
mkdir -p .work
export MIRV_AGENT_SMOKE_STATE="$PWD/.work/agent-smoke.json"
python3 tests/agent-smoke.py
owner_sql -c "DELETE FROM mirv_agent.agent_rate_limits"
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
python3 tests/agent-matching-smoke.py
owner_sql -c "DELETE FROM mirv_agent.agent_rate_limits"
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
python3 tests/agent-pc-adoption-smoke.py
python3 tests/agent-memory-smoke.py
test "$(owner_sql -c "SELECT count(*) FROM mirv.audit_events WHERE action='agent.discovered.auto_create' AND actor_type='system' AND actor_id IS NULL")" -gt 0
test "$(owner_sql -c "SELECT count(*) FROM mirv.audit_events WHERE action='inventory.create' AND actor_type='system' AND actor_id IS NULL")" -gt 0
test "$(owner_sql -c "SELECT count(*) FROM mirv.audit_events WHERE actor_type='system' AND actor_id IS NOT NULL")" = 0
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
state_get() {
  python3 -c 'import json,sys
v=json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): v=v[k]
print(v)' "$MIRV_AGENT_SMOKE_STATE" "$1"
}
cred="$(state_get credential)"
cred_hex="$(python3 -c 'import base64,hashlib,sys; print(hashlib.sha256(base64.urlsafe_b64decode(sys.argv[1].split("_",1)[1]+"="*(-len(sys.argv[1].split("_",1)[1])%4))).hexdigest())' "$cred")"
key="$(state_get keySecret)"
key_hex="$(python3 -c 'import base64,hashlib,sys; print(hashlib.sha256(base64.urlsafe_b64decode(sys.argv[1].split("_",1)[1]+"="*(-len(sys.argv[1].split("_",1)[1])%4))).hexdigest())' "$key")"
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.agent_credentials WHERE encode(digest,'hex')='$cred_hex'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.registration_keys WHERE encode(digest,'hex')='$key_hex'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.agent_requests t WHERE to_jsonb(t)::text ~ '(mirvk_|mirva_)'")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.agent_audit_events t WHERE to_jsonb(t)::text ~ '(mirvk_|mirva_)'")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.agent_events t WHERE to_jsonb(t)::text ~ '(mirvk_|mirva_)'")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_auth.integration_audit t WHERE to_jsonb(t)::text ~ '(mirvk_|mirva_)'")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv.audit_events t WHERE to_jsonb(t)::text ~ '(mirvk_|mirva_)'")" = 0
echo 'PASS: agent secrets stored only as SHA-256 digests, absent from audit and event payloads'
for action in agent.registration_key.create agent.registration_key.revoke agent.request.create agent.request.cancel agent.request.bulk agent.request.cancel_bulk agent.group.create agent.group.update agent.group.member.add agent.group.delete agent.schedule.create agent.schedule.update agent.schedule.delete agent.policy.update agent.revoke agent.credential.rotate agent.archive agent.restore agent.import agent.discovered.create_asset agent.discovered.ignore agent.discovered.link_existing agent.discovered.unlink agent.discrepancy.acknowledge agent.stock_suggestion.reject agent.inventory_suggestion.confirm agent.inventory_suggestion.reject agent.inventory_suggestion.stale; do
  test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.agent_audit_events WHERE action='$action'")" -gt 0
  test "$(owner_sql -c "SELECT count(*) FROM mirv.audit_events WHERE action='$action'")" -gt 0
done
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.agent_audit_events WHERE action='snapshot.accepted'")" -gt 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.agent_audit_events WHERE action='agent.enrolled'")" -gt 0
test "$(owner_sql -c "SELECT count(DISTINCT action) FROM mirv_auth.integration_audit WHERE action LIKE 'mcp.agent.%'")" -ge 10
echo 'PASS: every agent admin/MCP mutation and agent event is audited without secrets'
for mode in detach delete; do
  porg="$(state_get purge_$mode.org)"
  passet="$(state_get purge_$mode.asset)"
  test "$(owner_sql -c "SELECT count(*) FROM mirv.organizations WHERE id='$porg'")" = 0
  test "$(owner_sql -c "SELECT mode FROM mirv_auth.organization_purges WHERE org_id='$porg'")" = "$mode"
  test "$(owner_sql -c "SELECT count(*) FROM mirv.audit_events WHERE org_id='$porg' AND action='organization.purge.$mode'")" = 1
  test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.agents WHERE org_id='$porg'")" = 0
  test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.registration_keys WHERE org_id='$porg'")" = 0
  test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.agent_credentials WHERE org_id='$porg'")" = 0
  test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.snapshots WHERE org_id='$porg'")" = 0
  test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.observations WHERE org_id='$porg'")" = 0
  test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.agent_events WHERE org_id='$porg'")" = 0
  test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.agent_audit_events WHERE org_id='$porg'")" -gt 0
  test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.agent_audit_events WHERE org_id='$porg' AND details<>'{}'::jsonb")" = 0
  test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.agent_requests WHERE org_id='$porg' AND result<>'{}'::jsonb")" = 0
  if [[ "$mode" = detach ]]; then
    test "$(owner_sql -c "SELECT org_id IS NULL FROM mirv_inv.assets WHERE id='$passet'")" = t
  else
    test "$(owner_sql -c "SELECT count(*) FROM mirv_inv.assets WHERE id='$passet'")" = 0
  fi
done
echo 'PASS: agent purge detach/delete removes operational rows, preserves minimal audit/tombstones and never cascades detached assets'
r_org="$(state_get retention.org)"
r_keep="$(state_get retention.keep)"
r_old="$(state_get retention.old)"
r_receipt="$(state_get retention.receipt)"
owner_sql -c "UPDATE mirv_agent.snapshots SET received_at=clock_timestamp()-interval '500 days' WHERE org_id='$r_org'"
owner_sql -c "UPDATE mirv_agent.agent_requests SET created_at=clock_timestamp()-interval '500 days' WHERE org_id='$r_org' AND actor_type='agent' AND operation='agent.snapshot' AND request_key='$r_receipt'"
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.snapshots WHERE org_id='$r_org'")" = 3
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.agent_requests WHERE org_id='$r_org' AND actor_type='agent' AND operation='agent.snapshot' AND request_key='$r_receipt' AND NOT (result ? 'payload') AND result ? 'snapshot_id'")" = 1
test "$(owner_sql -c "SELECT (mirv_agent.retention_cleanup(clock_timestamp())->>'snapshots_deleted')::int")" = 0
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.snapshots WHERE org_id='$r_org'")" = 3
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.agent_requests WHERE org_id='$r_org' AND actor_type='agent' AND operation='agent.snapshot' AND request_key='$r_receipt'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.snapshots WHERE org_id='$r_org' AND sample_id='$r_old'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.snapshots WHERE org_id='$r_org' AND sample_id='$r_keep'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_agent.observations WHERE org_id='$r_org'")" -gt 0
echo 'PASS: snapshot history and compact delivery receipts are retained for the agent lifetime despite age and retention_days'
rm -f "$MIRV_AGENT_SMOKE_STATE"
unset MIRV_AGENT_SMOKE_STATE
owner_sql <<'SQL'
INSERT INTO mirv_agent.enrollments(identity_digest,public_key,hostname,os,arch,agent_version,capabilities,status,created_at,updated_at,last_request_at)
SELECT sha256(decode(md5('paged-pending-pub-a'||i)||md5('paged-pending-pub-b'||i),'hex')),
 decode(md5('paged-pending-pub-a'||i)||md5('paged-pending-pub-b'||i),'hex'),
 'paged-pending-'||lpad(i::text,3,'0'),'linux','amd64','0.5.2','["snapshot_v1"]'::jsonb,'pending',
 clock_timestamp()-interval '2 hours'+make_interval(secs=>i),
 clock_timestamp()-interval '2 hours'+make_interval(secs=>i),
 clock_timestamp()-interval '2 hours'+make_interval(secs=>i)
FROM generate_series(1,105) i
ON CONFLICT (identity_digest) DO NOTHING;
SQL
owner_sql -c "DELETE FROM mirv_agent.agent_rate_limits"
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
node web/agents-smoke.mjs
if [[ "${MIRV_FIREFOX_SMOKE:-0}" = 1 ]]; then
  owner_sql -c "DELETE FROM mirv_agent.agent_rate_limits"
  owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
  MIRV_AGENT_ENGINE=firefox node web/agents-smoke.mjs
fi
owner_sql -c "DELETE FROM mirv_agent.enrollments WHERE hostname LIKE 'paged-pending-%'"
source tests/restore-smoke.sh
"${dc[@]}" stop db
test "$(curl --silent --output /dev/null --write-out '%{http_code}' "$base/readyz")" = 503
test "$(curl --silent --output /dev/null --write-out '%{http_code}' "$base/healthz")" = 200
echo 'PASS: isolated database outage'
"${dc[@]}" start db
recovered=0
for i in $(seq 1 30); do
  if curl --fail --silent "$base/readyz" >/dev/null; then
    recovered=1
    break
  fi
  sleep 1
done
test "$recovered" = 1 || { echo 'FAIL: database did not recover' >&2; exit 1; }
echo 'PASS: database recovery'
owner_sql -c "DELETE FROM mirv_agent.agent_rate_limits"
MIRV_TRUSTED_PROXIES='127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,::1/128,fc00::/7' \
  "${dc[@]}" up -d --no-deps --force-recreate --wait --wait-timeout 60 app >/dev/null
base="http://$("${dc[@]}" port app 8080)"
export MIRV_TEST_BASE="$base"
python3 tests/trusted-proxy-smoke.py
owner_sql -c "DELETE FROM mirv_agent.agent_rate_limits"
owner_sql -c "UPDATE mirv_auth.login_budget SET window_start=clock_timestamp()-interval '2 minutes'"
./tests/agent-pc-e2e.sh
exit 0
