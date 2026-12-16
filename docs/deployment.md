# Deployment contract

Required: app + PostgreSQL, plus a short-lived migration service using the same image. No required external Vault or identity service. Published images: ghcr.io/mirivlad/mirv. Docker Compose v2+ and Portainer Docker Standalone Stack. Release compose references pinned prebuilt images, no local build context or source clone; persistent database, attachment and Vault key volumes, private DB network, configurable app port behind TLS proxy, non-root app, health/readiness checks, no Docker socket, no default admin password. Explicit secure first-run setup.

CI embeds version, full commit and UTC build time; footer links to official repo and commit. Document migration compatibility, backup before upgrades and rollback constraints.

Backup consistent checkpoint of database, attachments, instance config and manifest. Restore into isolated stack and verify. Open export Markdown/JSON/CSV plus original files and UUID manifest; no vault secret values. Keep the Vault root key backup separate from database backups; see vault.md.

## Foundation database bootstrap

For a fresh dedicated PostgreSQL instance, set two distinct strong random passwords in Portainer stack environment or a protected local .env file:

- MIRV_DB_OWNER_PASSWORD: database owner; supplied only to db and migrate.
- MIRV_DB_PASSWORD: restricted application role; at least 24 bytes.
- MIRV_DB_OWNER_USER defaults to mirv_owner; the app role is fixed to mirv_runtime.

The migrate job exits on success; the application starts only after it succeeds. The job must run again for each schema upgrade. Readiness fails for unknown or modified migrations and unsafe runtime privileges. Database traffic stays on the private Compose network; external PostgreSQL requires a separately designed TLS configuration and dedicated credentials. Do not share this role across instances.

The published 0.1 alpha.1 and alpha.2 are supported migration sources for 0.2; pre-migration experimental volumes have no supported upgrade path. Do not delete existing data to change roles or passwords. Backup and plan any actual migration separately. Portainer has been used for the Foundation preview; validate the upgrade in an isolated stack before using production data.

## Local administrator and public origin

Set MIRV_PUBLIC_ORIGIN to the exact external origin, e.g. https://mirv.example.org (no trailing slash). Use HTTPS behind a trusted reverse proxy. Default http://localhost:8080 is development-only; do not expose that configuration to a network.

After successful migration, create the first administrator using the one-shot service (stdin JSON, not command-line arguments or environment variables):

```sh
docker compose run --rm --no-deps -T migrate bootstrap
```

Provide one JSON object containing username and password on stdin using a trusted local terminal or secret-input workflow. Usernames are lowercase ASCII letters/digits with dot, underscore or hyphen; password at least 12 bytes. Do not put actual credentials into shell history, logs or repository. The command refuses if a user already exists. It does not change or reset existing users. Account recovery/MFA and web setup are not implemented yet.

For Portainer, the same command may be executed through an authorized Compose client on the host using the stack configuration. Do not expose the migration service to the web. A Portainer-only first-run workflow still needs testing.

## Portainer updates
While M.I.R.V. is in active development, use `ghcr.io/mirivlad/mirv:latest` in BOTH app and migrate services. The versioned tag is published too. Latest advances only after the release image passes its tests and the GitHub release is created. Every newly published release advances latest, regardless of its maturity. There is no separate stable channel during development. A future stable channel will be introduced only when production readiness is declared. Versioned tags remain available for pinning. Before re-pull/redeploy, back up PostgreSQL and keep the existing volumes and passwords. The migration service must be recreated/run and exit successfully before the updated app is ready. If Portainer does not recreate it, use an authorized Compose client to run the migration job explicitly. No automatic schema downgrade. Existing duplicate organization names are not modified by migration 003; resolve them using the directory actions.

Migration 004 enables explicit permanent deletion from the archive. It does not delete organizations during upgrade. Keep backups before upgrading; purged organizations cannot be restored through the UI.

## Reverse proxy for Runbooks and MCP

Keep the original public HTTPS origin and forward the /mcp, /oauth/ and
/.well-known/ routes as well as the application. For Nginx, set
client_max_body_size 64m if portable ZIP import is needed; M.I.R.V. still
enforces its smaller per-operation limits. Disable proxy buffering for MCP
and preserve the Authorization header. Never expose PostgreSQL or the
migration service publicly. Do not log Authorization, cookies, request bodies,
or OAuth query strings (authorization codes, state and challenges). A custom
access log using only the HTTP method, path without query, status and duration
is preferable for OAuth routes. No proxy cache for API, MCP or OAuth endpoints.

Test /healthz and /readyz after the update. Both the Bearer and OAuth
integration flows have automated local coverage; testing real external AI
clients is a post-release acceptance item. See mcp.md for client requirements.

## RC2 Vault upgrade

Update the Compose definition (not just the image) to include vault-key:/var/lib/mirv/vault-key and MIRV_VAULT_MANAGED_DIR. Preserve existing external key mounts and configuration. Initialize only a previously empty Vault explicitly in Settings. Keep the key volume separate from database backups. Never use down -v for an existing installation. See vault.md for root rotation and restore requirements.
