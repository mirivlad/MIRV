# Sourced only by compose-smoke.sh; all data is synthetic and the DB is disposable.
# Preserve a non-empty attachment in the backup, not merely an empty table.
owner_sql <<'SQL'
INSERT INTO mirv_kb.collections(id,org_id,name)
VALUES ('30000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','Backup fixture');
INSERT INTO mirv_kb.documents(id,collection_id,title,body,revision)
VALUES ('40000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001','Backup fixture','Synthetic backup document',1);
INSERT INTO mirv_kb.revisions(document_id,revision,title,body,actor_id)
VALUES ('40000000-0000-4000-8000-000000000001',1,'Backup fixture','Synthetic backup document','10000000-0000-4000-8000-000000000001');
INSERT INTO mirv_kb.attachments(document_id,filename,mime,content,actor_id,request_key)
VALUES ('40000000-0000-4000-8000-000000000001','backup.txt','application/octet-stream',convert_to('synthetic backup bytes','UTF8'),'10000000-0000-4000-8000-000000000001','backup-fixture-attachment');
SQL
owner_sql <<'SQL'
INSERT INTO mirv_dir.books(id,org_id) VALUES ('50000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001');
INSERT INTO mirv_dir.records(id,book_id,kind,name) VALUES ('60000000-0000-4000-8000-000000000001','50000000-0000-4000-8000-000000000001','department','Backup department');
INSERT INTO mirv_dir.records(book_id,kind,name,parent_id) VALUES ('50000000-0000-4000-8000-000000000001','staff','Backup employee','60000000-0000-4000-8000-000000000001');
INSERT INTO mirv_inv.assets(id,org_id,name,kind,allocation,condition,accounting,dir_book_id,department_id) VALUES ('70000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','Backup asset','pc','reserve','working','written_off','50000000-0000-4000-8000-000000000001','60000000-0000-4000-8000-000000000001');
SELECT mirv_inv.append_history('70000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001','create');
INSERT INTO mirv_inv.links(asset_id,document_id,created_by) VALUES ('70000000-0000-4000-8000-000000000001','40000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001');
INSERT INTO mirv_inv.assets(id,org_id,name,kind,allocation,parent_id) VALUES ('70000000-0000-4000-8000-000000000002','20000000-0000-4000-8000-000000000001','Backup component','component','service','70000000-0000-4000-8000-000000000001');
SELECT mirv_inv.append_history('70000000-0000-4000-8000-000000000002','10000000-0000-4000-8000-000000000001','component_move');
INSERT INTO mirv_inv.stock_items(id,org_id,name,unit,minimum) VALUES ('80000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001','Backup cable','meter',10);
INSERT INTO mirv_inv.stock_lots(item_id,received_on,quantity,initial_quantity,supplier) VALUES ('80000000-0000-4000-8000-000000000001','2026-12-17',12.345,20,'Backup supplier');
SELECT mirv_inv.stock_record('80000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001','receive','{"quantity":"20"}');

SQL
backup_dir="$(mktemp -d "$PWD/.work/restore.XXXXXX")"
dump="$backup_dir/mirv.dump"
"${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db pg_dump -h 127.0.0.1 -U mirv_owner -d mirv -Fc > "$dump"
test -s "$dump"
owner_sql -c 'CREATE DATABASE mirv_restore TEMPLATE template0'
"${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db pg_restore -h 127.0.0.1 -U mirv_owner -d mirv_restore --exit-on-error < "$dump"
restored() {
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db psql -X -h 127.0.0.1 -U mirv_owner -d mirv_restore -v ON_ERROR_STOP=1 -At "$@"
}
for relation in mirv.users mirv.organizations mirv.memberships mirv.audit_events mirv_auth.credentials mirv_auth.account_requests mirv_auth.account_audit mirv_auth.integration_tokens mirv_auth.integration_audit mirv_auth.oauth_clients mirv_auth.oauth_codes mirv_auth.oauth_grants mirv_auth.oauth_used_refresh mirv_auth.organization_purges mirv_kb.collections mirv_kb.documents mirv_kb.revisions mirv_kb.attachments mirv_kb.outside_events mirv_dir.books mirv_dir.records mirv_dir.requests mirv_inv.assets mirv_inv.history mirv_inv.requests mirv_inv.stock_items mirv_inv.stock_lots mirv_inv.stock_events mirv_inv.stock_requests public.mirv_schema_migrations; do
  test "$(owner_sql -c "SELECT count(*) FROM $relation")" = "$(restored -c "SELECT count(*) FROM $relation")"
done
test "$(restored -c "SELECT count(*) FROM pg_policies WHERE schemaname='mirv'")" = "$(owner_sql -c "SELECT count(*) FROM pg_policies WHERE schemaname='mirv'")"
test "$("${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_PASSWORD" db psql -X -h 127.0.0.1 -U mirv_runtime -d mirv_restore -v ON_ERROR_STOP=1 -At -c 'SELECT count(*) FROM mirv.organizations')" = 0
test "$(restored -c "SELECT encode(sha256(content),'hex') FROM mirv_kb.attachments WHERE request_key='backup-fixture-attachment'")" = "$(owner_sql -c "SELECT encode(sha256(content),'hex') FROM mirv_kb.attachments WHERE request_key='backup-fixture-attachment'")"
test "$(restored -c "SELECT p.name FROM mirv_dir.records r JOIN mirv_dir.records p ON p.id=r.parent_id AND p.book_id=r.book_id WHERE r.name='Backup employee'")" = 'Backup department'
test "$(restored -c "SELECT mirv_inv.asset_json('70000000-0000-4000-8000-000000000001')->>'department_name'")" = 'Backup department'
test "$(restored -c "SELECT snapshot->>'accounting' FROM mirv_inv.history WHERE asset_id='70000000-0000-4000-8000-000000000001'")" = 'written_off'
test "$(restored -c "SELECT mirv_inv.asset_json('70000000-0000-4000-8000-000000000002')->>'parent_name'")" = 'Backup asset'
test "$(restored -c "SELECT snapshot->>'parent_id' FROM mirv_inv.history WHERE asset_id='70000000-0000-4000-8000-000000000002'")" = '70000000-0000-4000-8000-000000000001'
test "$(restored -c "SELECT mirv_inv.stock_json('80000000-0000-4000-8000-000000000001')->>'quantity'")" = '12.345'
test "$(restored -c "SELECT data->>'quantity' FROM mirv_inv.stock_events WHERE item_id='80000000-0000-4000-8000-000000000001'")" = '20'
echo 'PASS: quantitative stock balance, lot and event restored'
test "$(restored -c "SELECT count(*) FROM mirv_inv.links WHERE document_id='40000000-0000-4000-8000-000000000001'")" = 1
echo 'PASS: non-empty typed link restored'
echo 'PASS: non-empty Inventory record, composition, directory reference and history restored'
echo 'PASS: organization directory relationships preserved by dump/restore'
echo 'PASS: non-empty attachment content preserved by dump/restore'
echo 'PASS: PostgreSQL dump/restore to an independent database, record counts, ACL and RLS'
rm -f "$dump"
rmdir "$backup_dir"
