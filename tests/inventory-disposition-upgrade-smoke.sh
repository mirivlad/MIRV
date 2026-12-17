#!/usr/bin/env bash
# Verify compatibility with a 026 development database containing a prior disposition.
# Build/tag the 026 image and the current image before running.
set -euo pipefail
cd "$(dirname "$0")/.."
project="mirv-disposition-upgrade-$$"
export MIRV_IMAGE="${MIRV_INVENTORY_OLD_IMAGE:-mirv:inventory-026-test}"
new="${MIRV_TEST_IMAGE:-mirv:foundation-smoke}"
export MIRV_DB_PASSWORD="$(openssl rand -hex 24)"
export MIRV_DB_OWNER_PASSWORD="$(openssl rand -hex 24)"
export MIRV_TEST_ADMIN_PASSWORD="$(openssl rand -hex 24)"
export MIRV_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
export MIRV_PUBLIC_ORIGIN="http://127.0.0.1:$MIRV_PORT"
export MIRV_BIND=127.0.0.1
dc=(docker compose -p "$project" -f compose.yaml)
state="$(mktemp)"
trap '"${dc[@]}" down -v --remove-orphans >/dev/null; rm -f "$state"' EXIT
sql() {
 "${dc[@]}" exec -T -e PGPASSWORD="$MIRV_DB_OWNER_PASSWORD" db psql -X -h 127.0.0.1 -U mirv_owner -d mirv -v ON_ERROR_STOP=1 -At "$@"
}
"${dc[@]}" up --no-build --pull never -d --wait --wait-timeout 120
test "$(sql -c 'SELECT max(version) FROM public.mirv_schema_migrations')" = 26
printf '{"username":"rootadmin","password":"%s"}' "$MIRV_TEST_ADMIN_PASSWORD" | "${dc[@]}" run --rm --no-deps -T migrate bootstrap
python3 tests/inventory_disposition_upgrade.py before "$state"
export MIRV_IMAGE="$new"
"${dc[@]}" up --no-build --pull never -d --wait --wait-timeout 120
test "$(sql -c 'SELECT max(version) FROM public.mirv_schema_migrations')" = 33
python3 tests/inventory_disposition_upgrade.py after "$state"
