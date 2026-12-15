# Sourced only by compose-smoke.sh; all data is synthetic and the DB is disposable.
backup_dir="$(mktemp -d "$PWD/.work/restore.XXXXXX")"
dump="$backup_dir/mirv.dump"
"${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db pg_dump -h 127.0.0.1 -U mirv_owner -d mirv -Fc > "$dump"
test -s "$dump"
owner_sql -c 'CREATE DATABASE mirv_restore TEMPLATE template0'
"${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db pg_restore -h 127.0.0.1 -U mirv_owner -d mirv_restore --exit-on-error < "$dump"
restored() {
  "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db psql -X -h 127.0.0.1 -U mirv_owner -d mirv_restore -v ON_ERROR_STOP=1 -At "$@"
}
for relation in mirv.users mirv.organizations mirv.memberships mirv.audit_events mirv_auth.credentials mirv_auth.organization_purges mirv_kb.collections mirv_kb.documents mirv_kb.revisions public.mirv_schema_migrations; do
  test "$(owner_sql -c "SELECT count(*) FROM $relation")" = "$(restored -c "SELECT count(*) FROM $relation")"
done
test "$(restored -c "SELECT count(*) FROM pg_policies WHERE schemaname='mirv'")" = "$(owner_sql -c "SELECT count(*) FROM pg_policies WHERE schemaname='mirv'")"
test "$("${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_PASSWORD" db psql -X -h 127.0.0.1 -U mirv_runtime -d mirv_restore -v ON_ERROR_STOP=1 -At -c 'SELECT count(*) FROM mirv.organizations')" = 0
echo 'PASS: PostgreSQL dump/restore to an independent database, record counts, ACL and RLS'
rm -f "$dump"
rmdir "$backup_dir"
