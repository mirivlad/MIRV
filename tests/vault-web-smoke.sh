#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .work
fixture="$(mktemp -d "$PWD/.work/vault-web.XXXXXX")"
project="mirv-vault-web-$$"
export MIRV_IMAGE="${MIRV_TEST_IMAGE:-mirv:vault-web-smoke}"
export MIRV_DB_NAME=mirv
export MIRV_DB_OWNER_USER=mirv_owner
export MIRV_DB_PASSWORD="$(openssl rand -hex 24)"
export MIRV_DB_OWNER_PASSWORD="$(openssl rand -hex 24)"
export MIRV_TEST_ADMIN_PASSWORD="$(openssl rand -hex 24)"
export MIRV_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
export MIRV_BIND=127.0.0.1
export MIRV_PUBLIC_ORIGIN="http://127.0.0.1:$MIRV_PORT"
export MIRV_TEST_BASE="$MIRV_PUBLIC_ORIGIN"
export MIRV_VAULT_ROOT_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
export MIRV_VAULT_ROOT_PATH="$fixture/root"
dc=(docker compose -p "$project" -f compose.yaml -f compose.vault.yaml)
cleanup(){ "${dc[@]}" down -v --remove-orphans >/dev/null 2>&1 || true; rm -f "$fixture/root"; rmdir "$fixture"; }
trap cleanup EXIT
# Create a disposable synthetic key with exactly the container's required UID.
# No production key, credential, stack, or database is accessed.
docker run --rm --network none -v "$fixture:/fixture" alpine:3.23 sh -ec 'umask 077; head -c 32 /dev/urandom > /fixture/root; chown 65532:65532 /fixture/root; chmod 400 /fixture/root'
if [[ -z "${MIRV_TEST_IMAGE:-}" ]]; then
 docker build -t "$MIRV_IMAGE" --build-arg COMMIT="$(git rev-parse HEAD)" .
fi
"${dc[@]}" config --quiet
"${dc[@]}" up -d --no-build --pull never --wait --wait-timeout 120
printf '{"username":"rootadmin","password":"%s"}' "$MIRV_TEST_ADMIN_PASSWORD" | "${dc[@]}" run --rm --no-deps -T migrate bootstrap
node tests/vault-web-smoke.mjs
owner_sql() {
 "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db psql -X -h 127.0.0.1 -U mirv_owner -d mirv -v ON_ERROR_STOP=1 -At "$@"
}
test "$(owner_sql -c 'SELECT count(*) FROM mirv_vault.revisions')" = 2
test "$(owner_sql -c "SELECT count(*) FROM mirv.audit_events WHERE action='vault.reveal.copy'")" = 1
test "$(owner_sql -c "SELECT count(*) FROM mirv_vault.revisions WHERE position(convert_to('synthetic-replacement','UTF8') in envelope)>0")" = 0
echo 'PASS immutable revisions, copy audit and encrypted persistence'
