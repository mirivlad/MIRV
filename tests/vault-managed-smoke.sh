#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
project="mirv-vault-managed-$$"
backup="$project-key-backup"
next="$project-key-next"
recover="$project-recovered-app"
mkdir -p .work
fixture="$(mktemp -d "$PWD/.work/vault-managed.XXXXXX")"
export MIRV_IMAGE="${MIRV_TEST_IMAGE:-mirv:foundation-smoke}"
export MIRV_DB_NAME=mirv MIRV_DB_OWNER_USER=mirv_owner
export MIRV_DB_PASSWORD="$(openssl rand -hex 24)"
export MIRV_DB_OWNER_PASSWORD="$(openssl rand -hex 24)"
export MIRV_TEST_ADMIN_PASSWORD="$(openssl rand -hex 24)"
export MIRV_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
export MIRV_BIND=127.0.0.1
export MIRV_PUBLIC_ORIGIN="http://127.0.0.1:$MIRV_PORT" MIRV_TEST_BASE="http://127.0.0.1:$MIRV_PORT"
dc=(docker compose -p "$project" -f compose.yaml)
cleanup(){ docker rm -f "$recover" >/dev/null 2>&1 || true; "${dc[@]}" down -v --remove-orphans >/dev/null 2>&1 || true; docker volume rm "$backup" "$next" >/dev/null 2>&1 || true; rm -f "$fixture/db.dump"; rmdir "$fixture"; }
trap cleanup EXIT
"${dc[@]}" up --no-build --pull never -d --wait --wait-timeout 120
printf '{"username":"rootadmin","password":"%s"}' "$MIRV_TEST_ADMIN_PASSWORD" | "${dc[@]}" run --rm --no-deps -T migrate bootstrap
python3 tests/vault-managed-smoke.py create
owner_sql(){ "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db psql -X -h 127.0.0.1 -U mirv_owner -d "${DB_OVERRIDE:-mirv}" -v ON_ERROR_STOP=1 -At "$@"; }
test "$(owner_sql -c 'SELECT count(*) FROM mirv_vault.root_binding')" = 1
test "$(owner_sql -c 'SELECT count(*) FROM mirv_vault.root_events')" = 1
test "$(owner_sql -c 'SELECT count(*) FROM mirv_vault.revisions')" = 1
cipher="$(owner_sql -c "SELECT encode(sha256(envelope),'hex') FROM mirv_vault.revisions")"
docker volume create "$backup" >/dev/null
docker volume create "$next" >/dev/null
docker run --rm --network none -v "$project"_vault-key:/source:ro -v "$backup":/backup alpine:3.23 sh -ec 'cp -p /source/root.bin /backup/root.bin; chown 65532:65532 /backup; chmod 700 /backup'
"${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db pg_dump -h 127.0.0.1 -U mirv_owner -d mirv -Fc > "$fixture/db.dump"
"${dc[@]}" stop app
docker run --rm --network none -v "$project"_vault-key:/target alpine:3.23 sh -ec 'rm /target/root.bin'
"${dc[@]}" up --no-build --pull never -d --wait --wait-timeout 120 app
python3 tests/vault-managed-smoke.py blocked
docker run --rm --network none -v "$project"_vault-key:/target alpine:3.23 sh -ec 'test ! -e /target/root.bin'
"${dc[@]}" stop app
docker run --rm --network none -v "$backup":/backup:ro -v "$project"_vault-key:/target alpine:3.23 sh -ec 'cp -p /backup/root.bin /target/root.bin; dd if=/dev/urandom of=/target/root.bin bs=1 count=32 seek=16 conv=notrunc 2>/dev/null'
"${dc[@]}" up --no-build --pull never -d --wait --wait-timeout 120 app
python3 tests/vault-managed-smoke.py blocked
"${dc[@]}" stop app
docker run --rm --network none -v "$backup":/backup:ro -v "$project"_vault-key:/target alpine:3.23 sh -ec 'cp -p /backup/root.bin /target/root.bin'
owner_sql -c 'CREATE DATABASE mirv_recovered TEMPLATE template0'
"${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db pg_restore -h 127.0.0.1 -U mirv_owner -d mirv_recovered --exit-on-error < "$fixture/db.dump"
start_recovered(){
 "${dc[@]}" run --no-deps -d --name "$recover" --service-ports -e MIRV_DB_NAME=mirv_recovered "$@" app >/dev/null
 for i in $(seq 1 50);do if curl -fsS "$MIRV_PUBLIC_ORIGIN/readyz" >/dev/null 2>&1;then return 0;fi;sleep 1;done
 return 1
}
start_recovered
python3 tests/vault-managed-smoke.py check
docker rm -f "$recover" >/dev/null
# Generate a distinct root in a protected separate volume. Rotate only the
# recovered database; the original encrypted records must remain unchanged.
docker run --rm --network none -v "$next":/next alpine:3.23 sh -ec 'chown 65532:65532 /next; chmod 700 /next'
docker run --rm --network none -e MIRV_VAULT_ROTATE_NEW_DIR=/next -v "$next":/next "$MIRV_IMAGE" vault-keygen
"${dc[@]}" run --rm --no-deps -T -e MIRV_DB_NAME=mirv_recovered -e MIRV_VAULT_MANAGED_DIR=/old -e MIRV_VAULT_ROTATE_NEW_DIR=/next -v "$backup":/old:ro -v "$next":/next:ro migrate vault-rotate
start_recovered
python3 tests/vault-managed-smoke.py blocked
docker rm -f "$recover" >/dev/null
start_recovered -e MIRV_VAULT_MANAGED_DIR=/next -v "$next":/next:ro
python3 tests/vault-managed-smoke.py check
test "$(DB_OVERRIDE=mirv_recovered owner_sql -c "SELECT count(*) FROM mirv_vault.root_events WHERE action='rotate'")" = 1
test "$(DB_OVERRIDE=mirv_recovered owner_sql -c "SELECT encode(sha256(envelope),'hex') FROM mirv_vault.revisions")" = "$cipher"
echo 'PASS: actual nonempty database recovery with separate key backup, authenticated offline root rewrap, old key rejected, ciphertext unchanged'
