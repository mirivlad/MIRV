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
if [[ "$old" == *:v0.5.0 ]]; then old_schema=51; fi
if [[ "$old" == *:v0.5.1 ]]; then old_schema=53; fi
if [[ "$old" == *:v0.5.3 ]]; then old_schema=56; fi
if [[ "$old" == *:v0.5.4 ]]; then old_schema=57; fi
if [[ "$old" == *:v0.5.5 ]]; then old_schema=58; fi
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
if [[ "$old_schema" -ge 51 ]]; then
sql <<'SQL'
INSERT INTO mirv_auth.credentials(user_id,password_hash,instance_admin)
VALUES ('10000000-0000-4000-8000-000000000001','unused',false);
INSERT INTO mirv_kb.attachments(document_id,filename,mime,content,actor_id,request_key)
VALUES ('40000000-0000-4000-8000-000000000001','upgrade.txt','application/octet-stream',convert_to('upgrade attachment bytes','UTF8'),'10000000-0000-4000-8000-000000000001','upgrade-fixture-attachment');
INSERT INTO mirv_inv.assets(id,org_id,name,kind,allocation,condition,accounting)
VALUES ('71000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','Upgrade asset','pc','reserve','working','written_off');
SELECT mirv_inv.append_history('71000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001','create');
INSERT INTO mirv_inv.assets(id,org_id,name,kind,allocation,parent_id)
VALUES ('71000000-0000-4000-8000-000000000002','20000000-0000-4000-8000-000000000001','Upgrade component','component','service','71000000-0000-4000-8000-000000000001');
SELECT mirv_inv.append_history('71000000-0000-4000-8000-000000000002','10000000-0000-4000-8000-000000000001','component_move');
INSERT INTO mirv_inv.stock_items(id,org_id,name,unit,minimum) VALUES ('81000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','Upgrade cable','meter',10);
INSERT INTO mirv_inv.stock_lots(item_id,received_on,quantity,initial_quantity,supplier) VALUES ('81000000-0000-4000-8000-000000000001','2026-12-17',12.345,20,'Upgrade supplier');
INSERT INTO mirv_agent.registration_keys(id,org_id,key_kind,label,digest,created_by)
VALUES ('90000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','org','Upgrade key',decode(repeat('ab',32),'hex'),'10000000-0000-4000-8000-000000000001');
INSERT INTO mirv_agent.agents(id,org_id,created_by_key_id,hostname,os,arch,agent_version)
VALUES ('91000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','90000000-0000-4000-8000-000000000001','upgrade-agent','linux','amd64','0.5.0');
INSERT INTO mirv_agent.agent_credentials(id,org_id,agent_id,digest)
VALUES ('92000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000001',decode(repeat('cd',32),'hex'));
INSERT INTO mirv_agent.snapshots(id,org_id,agent_id,source,sample_id,content_sha256,payload,payload_bytes,uncompressed_bytes,collected_at,agent_version,summary)
VALUES ('93000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','91000000-0000-4000-8000-000000000001','agent','94000000-0000-4000-8000-000000000001',decode(repeat('ef',32),'hex'),convert_to('{}','UTF8'),2,2,'2026-12-18T12:00:00Z','0.5.0','{"host":{"hostname":"upgrade-agent"}}');
INSERT INTO mirv_agent.agent_audit_events(org_id,actor_type,actor_id,action,object_type,object_id,details)
VALUES ('20000000-0000-4000-8000-000000000001','agent','91000000-0000-4000-8000-000000000001','agent.enrolled','agent','91000000-0000-4000-8000-000000000001','{"hostname":"upgrade-agent"}');
INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
VALUES ('user','10000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','agent.import','upgrade-agent-import',decode(repeat('01',32),'hex'),'{"status":"accepted"}');
INSERT INTO mirv_agent.agent_policies(org_id,auto_create_unrecorded,retention_days,version,updated_by)
VALUES ('20000000-0000-4000-8000-000000000001',true,45,1,'10000000-0000-4000-8000-000000000001');
INSERT INTO mirv_auth.integration_tokens(id,token_hash,user_id,org_id,scope_orgs,label,can_write,expires_at)
VALUES ('50000000-0000-4000-8000-000000000002',sha256(decode(repeat('01',32),'hex')),'10000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001',ARRAY['20000000-0000-4000-8000-000000000001'::uuid],'Upgrade MCP token',false,NULL);
SQL
fi
if [[ "$old" == *:v0.4.0-rc.2 ]]; then
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db pg_dump -h 127.0.0.1 -U mirv_owner -d mirv -Fc > "$backup_dir/pre-upgrade.dump"
  test -s "$backup_dir/pre-upgrade.dump"
fi
export MIRV_IMAGE="$new"
# Changing the image recreates app and migrate, while preserving the database.
"${dc[@]}" up --no-build --pull never -d --wait --wait-timeout 120
test "$(sql -c 'SELECT max(version) FROM public.mirv_schema_migrations')" = 59
test "$(sql -c "SELECT count(*) FROM mirv.organizations WHERE name='Duplicate' AND archived_at IS NULL")" = 2
test "$(sql -c 'SELECT count(*) FROM mirv.memberships')" = 2
test "$(sql -c 'SELECT count(*) FROM mirv.audit_events')" = 2
test "$(sql -c "SELECT count(*) FROM mirv.organizations WHERE id IN ('20000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000002')")" = 2
if [[ "$old_schema" -ge 51 ]]; then
  test "$(sql -c 'SELECT count(*) FROM mirv_inv.assets')" = 2
else
  test "$(sql -c 'SELECT count(*) FROM mirv_inv.assets')" = 0
fi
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
if [[ "$old_schema" -ge 51 ]]; then
  test "$(sql -c "SELECT convert_from(content,'UTF8') FROM mirv_kb.attachments WHERE actor_id='10000000-0000-4000-8000-000000000001' AND request_key='upgrade-fixture-attachment'")" = 'upgrade attachment bytes'
  test "$(sql -c "SELECT mirv_inv.asset_json('71000000-0000-4000-8000-000000000001')->>'name'")" = 'Upgrade asset'
  test "$(sql -c "SELECT count(*) FROM mirv_inv.history WHERE asset_id='71000000-0000-4000-8000-000000000001'")" = 1
  test "$(sql -c "SELECT mirv_inv.asset_json('71000000-0000-4000-8000-000000000002')->>'parent_name'")" = 'Upgrade asset'
  test "$(sql -c "SELECT count(*) FROM mirv_inv.history WHERE asset_id='71000000-0000-4000-8000-000000000002'")" = 1
  test "$(sql -c "SELECT mirv_inv.stock_json('81000000-0000-4000-8000-000000000001')->>'quantity'")" = '12.345'
  test "$(sql -c "SELECT supplier FROM mirv_inv.stock_lots WHERE item_id='81000000-0000-4000-8000-000000000001'")" = 'Upgrade supplier'
  test "$(sql -c "SELECT hostname FROM mirv_agent.agents WHERE id='91000000-0000-4000-8000-000000000001'")" = 'upgrade-agent'
  test "$(sql -c "SELECT sample_id FROM mirv_agent.snapshots WHERE id='93000000-0000-4000-8000-000000000001'")" = '94000000-0000-4000-8000-000000000001'
  test "$(sql -c "SELECT retention_days FROM mirv_agent.agent_policies WHERE org_id='20000000-0000-4000-8000-000000000001'")" = 45
  test "$(sql -c "SELECT count(*) FROM mirv_agent.agent_audit_events WHERE action='agent.enrolled' AND org_id='20000000-0000-4000-8000-000000000001'")" = 1
  test "$(sql -c "SELECT count(*) FROM mirv_agent.agent_requests WHERE operation='agent.import' AND request_key='upgrade-agent-import'")" = 1
fi
curl -fsS "$MIRV_PUBLIC_ORIGIN/readyz" >/dev/null
echo "PASS: actual $old upgrade preserves legacy duplicates, identifiers, memberships and audit"
if [[ "$old_schema" -ge 51 ]]; then
  "${dc[@]}" run --rm --no-deps migrate >/dev/null
  test "$(sql -c 'SELECT max(version) FROM public.mirv_schema_migrations')" = 59
  test "$(sql -c 'SELECT count(*) FROM mirv_inv.assets')" = 2
  "${dc[@]}" restart app >/dev/null
  for _ in $(seq 1 30); do
    if curl -fsS "$MIRV_PUBLIC_ORIGIN/readyz" >/dev/null 2>&1; then break; fi
    sleep 1
  done
  curl -fsS "$MIRV_PUBLIC_ORIGIN/readyz" >/dev/null
  python3 - "$MIRV_PUBLIC_ORIGIN" <<'PY'
import base64, json, sys, urllib.request
base = sys.argv[1]
org = '20000000-0000-4000-8000-000000000001'
token = 'mirv_' + base64.urlsafe_b64encode(bytes([1] * 32)).decode().rstrip('=')
def rpc(method, params=None, ident=1):
    payload = {'jsonrpc': '2.0', 'method': method}
    if ident is not None:
        payload['id'] = ident
    if params is not None:
        payload['params'] = params
    req = urllib.request.Request(base + '/mcp', data=json.dumps(payload).encode(), headers={
        'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream',
        'MCP-Protocol-Version': '2025-11-25', 'Authorization': 'Bearer ' + token})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.load(resp)
rpc('initialize', {'protocolVersion': '2025-11-25', 'capabilities': {},
                   'clientInfo': {'name': 'MIRV upgrade check', 'version': '1'}})
def call(name, args):
    out = rpc('tools/call', {'name': name, 'arguments': args})
    assert not out['result'].get('isError'), out
    return json.loads(out['result']['content'][0]['text'])
cols = call('list_collections', {'org_id': org})
assert any(x['id'] == '30000000-0000-4000-8000-000000000001' and x['name'] == 'Legacy collection' for x in cols), cols
doc = call('get_document', {'id': '40000000-0000-4000-8000-000000000001'})
assert doc['body'] == 'Preserve this content', doc
assert len(call('list_revisions', {'id': '40000000-0000-4000-8000-000000000001'})) == 1
assets = call('list_assets', {'org_id': org})
assert {x['id'] for x in assets} == {'71000000-0000-4000-8000-000000000001', '71000000-0000-4000-8000-000000000002'}, assets
stock = call('list_stock', {'org_id': org})
assert stock[0]['id'] == '81000000-0000-4000-8000-000000000001', stock
agents = call('list_agents', {'org_id': org})
assert any(x['id'] == '91000000-0000-4000-8000-000000000001' for x in agents), agents
attrs = call('list_attachments', {'document_id': '40000000-0000-4000-8000-000000000001'})
assert attrs[0]['filename'] == 'upgrade.txt', attrs
attachment = call('get_attachment', {'id': attrs[0]['id']})
assert base64.b64decode(attachment['content_base64']) == b'upgrade attachment bytes', attachment
PY
  echo "PASS: $old upgrade preserves Inventory/stock/Runbooks attachments/agent data, repeated migration and MCP reads"
fi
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
