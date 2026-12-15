#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
name="mirv-vault-test-$$"
export MIRV_VAULT_INTEGRATION_TEST=1
export MIRV_DB_HOST="$name"
export MIRV_DB_NAME=mirv_vault_test
export MIRV_DB_USER=mirv_runtime
export MIRV_DB_OWNER_USER=mirv_owner
export MIRV_DB_SSLMODE=disable
export MIRV_DB_PASSWORD="$(openssl rand -hex 24)"
export MIRV_DB_OWNER_PASSWORD="$(openssl rand -hex 24)"
export POSTGRES_USER="$MIRV_DB_OWNER_USER"
export POSTGRES_PASSWORD="$MIRV_DB_OWNER_PASSWORD"
export POSTGRES_DB="$MIRV_DB_NAME"
cleanup() {
 docker rm -f -v "$name" >/dev/null 2>&1 || true
 docker network rm "$name" >/dev/null 2>&1 || true
}
docker network create --internal "$name" >/dev/null
trap cleanup EXIT
docker run -d --name "$name" --network "$name" -e POSTGRES_USER -e POSTGRES_PASSWORD -e POSTGRES_DB postgres:17-alpine >/dev/null
for i in $(seq 1 40); do
 if docker exec "$name" pg_isready -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" >/dev/null 2>&1; then break; fi
 sleep 1
done
docker exec "$name" pg_isready -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" >/dev/null
cache="${MIRV_GO_TEST_CACHE:-$PWD/.work}"
mkdir -p "$cache/gocache" "$cache/gomodcache"
# Dependencies may already be cached by CI. The test runs with no external
# network access; the temporary PostgreSQL port is never published.
docker run --rm -u "$(id -u):$(id -g)" --network "$name" \
 -e MIRV_VAULT_INTEGRATION_TEST -e MIRV_DB_HOST -e MIRV_DB_NAME \
 -e MIRV_DB_USER -e MIRV_DB_OWNER_USER -e MIRV_DB_SSLMODE \
 -e MIRV_DB_PASSWORD -e MIRV_DB_OWNER_PASSWORD \
 -e HOME=/cache -e GOCACHE=/cache/gocache -e GOMODCACHE=/cache/gomodcache \
 -v "$cache:/cache" -v "$PWD:/work:ro" -w /work golang:1.26-alpine \
 go test -count=1 -v ./cmd/mirv -run '^TestVaultStoreIntegration$'
