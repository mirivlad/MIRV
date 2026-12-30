# Deployment contract

Required: app + PostgreSQL, plus a short-lived migration service using the same image. No required external Vault or identity service. Published images: ghcr.io/mirivlad/mirv. Docker Compose v2+ and Portainer Docker Standalone Stack. Release compose references pinned prebuilt images, no local build context or source clone; persistent database, attachment and Vault key volumes, private DB network, configurable app port behind TLS proxy, non-root app, health/readiness checks, no Docker socket, no default admin password. Explicit secure first-run setup.

CI embeds version, full commit and UTC build time; footer links to official repo and commit. Document migration compatibility, backup before upgrades and rollback constraints.

Backup requires a consistent PostgreSQL dump plus a separate protected Vault root-key backup; attachments and module data live in PostgreSQL. Restore into an isolated stack and verify nonempty records, attachments, links, stock and Vault reveal; see vault.md. The portable Runbook ZIP bundle and Inventory CSV/XLSX exchange are not full backups and contain no Vault secret values. Keep the Vault root key backup separate from database backups.

## Foundation database bootstrap

For a fresh dedicated PostgreSQL instance, set two distinct strong random passwords in Portainer stack environment or a protected local .env file:

- MIRV_DB_OWNER_PASSWORD: database owner; supplied only to db and migrate.
- MIRV_DB_PASSWORD: restricted application role; at least 24 bytes.
- MIRV_DB_OWNER_USER defaults to mirv_owner; the app role is fixed to mirv_runtime.

The migrate job exits on success; the application starts only after it succeeds. The job must run again for each schema upgrade. Readiness fails for unknown or modified migrations and unsafe runtime privileges. Database traffic stays on the private Compose network; external PostgreSQL requires a separately designed TLS configuration and dedicated credentials. Do not share this role across instances.

CI and the release workflow test direct upgrades to the current schema (001–053) from published images on a disposable stack: CI covers v0.1.0-alpha.2, v0.2.1, v0.2.2, v0.3.0-rc.1, v0.3.0, v0.4.0-rc.2 and v0.5.0, and the release workflow also runs v0.1.0-alpha.1 and checks the exact release image. Pre-migration experimental volumes have no supported upgrade path. Do not delete existing data to change roles or passwords. Backup and plan any actual migration separately. Portainer has been used for the Foundation preview; validate the upgrade in an isolated stack before using production data.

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

## Upgrading from 0.3.0 to 0.4

Before updating from v0.3.0, take a PostgreSQL dump and a separate protected Vault root-key backup (see vault.md). Inventory migrations 025–034 are additive and run through the same one-shot migration service; do not start an older binary on the newer schema. To roll back, restore the pre-upgrade database and matching Vault key with the old image; do not downgrade in place. Existing general MCP organization-scoped credentials keep their scopes and gain access to the new Inventory tools within those rights; review or revoke them if that access is unintended. Legacy OAuth scope names are retained. No Vault-value access is added.

## Upgrading to the MIRV Agent server foundation (agent migrations 035–059; v0.5.0 schema 51, v0.5.1 schema 53, v0.5.2 schema 55, v0.5.3 schema 56, v0.5.4 schema 57, v0.5.5 schema 58, v0.5.6 schema 59)

Migrations 035–048 add the private `mirv_agent` schema, server APIs, scheduler support, request lifecycle, snapshots, artifact metadata and Inventory matching/discrepancy/stock suggestion workflows. They are forward-only and additive: existing Runbooks, Directory, Inventory and Vault data are not rewritten. Migration 042 replaces the former leased command queue with server-addressed requests and preserves existing history; migration 043 applies the changed-state snapshot history decision (first snapshot stored, later snapshots only on material configuration change, compact unchanged-delivery receipts in `agent_requests`, permanent history/receipts with no time-based snapshot retention, and a content-hash `state_sha256` backfill that may store one extra snapshot on the first post-upgrade collection from a pre-release database); migration 044 adds stable observation identity/matching, manual resolution, partial-collection-safe discrepancy history, optional race-safe unrecorded auto-create, and confirmed stock suggestion extraction through the existing Inventory lifecycle, with non-cascading nullable Inventory references and a trigger removing stale matches on archive/transfer/disposition/delete; migration 045 adds typed identifier normalization, primary inventory (host + directly attached component cards with origin `primary_inventory`, no stock movements, system actor audit without user-session impersonation), persisted manual ignore/unlink and strict reasoned/stale-checked stock suggestions; migration 046 preserves multiplicity of identical components without unique IDs, enforces type-compatible matching, prevents organization-wide component duplicates/moves via conflict/ambiguous candidates, rechecks target-PC binding on stock confirmation and reports previous-PC component mismatches on manual host rebind without moving Inventory property; migration 047 adds persisted composition reconciliation proposals (install/move/accept/remove) refreshed on changed snapshots and confirmed only through existing Inventory lifecycle/stock/primary transactions with stale checks and audit; migration 048 hardens incomplete-snapshot absence handling, serial-less known-PC multiplicity/occupancy reconciliation and manual component choice precedence with lifecycle proposals and explicit conflict. Before updating from v0.4.0-rc.2 (schema 34) or v0.5.0 (schema 51), take a PostgreSQL dump and a protected Vault root-key backup, then let the one-shot migration service complete. Do not start an older binary on the newer schema (the published v0.5.0 is schema 51; v0.5.3 is schema 56; v0.5.4 is schema 57; published v0.5.5 is schema 58; current branch/v0.5.6 is schema 59, including Inventory identity migrations 049–050, unsigned artifact catalog migration 051, Inventory MCP parity migration 052, Runbooks MCP parity migration 053, keyless enrollment migration 054, inventory status links migration 055, PC adoption migration 056, peripheral review fixes migration 057, explicit peripheral identity fixes migration 058 and Linux memory facts recovery/helper integration migration 059). Migration 053 extends the Runbooks MCP adapter with collection/document lifecycle moves, archive/restore, attachments, templates and revision history through existing ACL, audit, versioning and idempotency services without changing Runbooks tables or stored data. Migration 052 extends Inventory MCP reads with component targets, paginated expiring software through a shared REST/MCP service, link candidates/filters, history actor type and explicit duplicate-identifier errors without changing Inventory tables or data; remaining intentional parity limitations are documented in docs/mcp.md. Migration 051 drops publisher-signing artifact columns/functions and clears derived artifact rows for re-sync of the embedded unsigned catalog; existing agents/credentials/snapshots remain intact. Older signed-build agents require a manual reinstall/package upgrade before self-update works with unsigned catalog manifests; old bootstrap files with removed signing/artifact fields must be regenerated (documented in docs/agent-operations.md). The supported rollback is to restore the pre-upgrade dump with the matching old image; do not downgrade in place. Registration keys and agent credentials are stored only as SHA-256 digests and are shown once. Default repository/CI builds keep the embedded artifact catalog empty, so install/update endpoints fail closed; the published v0.5.0 image embeds its 11 unsigned 0.5.0 artifacts (`min_version=0.5.0`), and v0.5.1 release builds require an explicit validated `min_version=0.5.0` so installed 0.5.0 agents can self-update.

From published v0.5.1 (schema 53) to v0.5.2 (schema 55), migration 054 adds the keyless enrollment approval table/functions, package key metadata lookup and observation identifier normalization; migration 055 replaces agent list/detail/history API functions with no table or stored-data rewrite. From schema 55 (v0.5.2) to schema 56 (v0.5.3), migration 056 adds PC-adoption classification/triggers and functions, extends primary-inventory host fields in place, adds host<->peripheral link support and asset agent context, and preserves existing agents, credentials, snapshots, registration keys, manual/primary Inventory cards, links, history, policies and audit. From published v0.5.3 (schema 56) to v0.5.4 (schema 57), migration 057 replaces peripheral candidate/adoption compatibility functions without editing migration 056: same-model peripheral observations with different strong serials never merge by name, explicit targets verify type/organization/manufacturer/strong-ID conflict/compatibility, and existing active erroneous links are left untouched while open `accounting` discrepancies with `details.reason=peripheral_link_review` are recorded for manual review. From published v0.5.4 (schema 57) to v0.5.5 (schema 58), migration 058 replaces peripheral strong matching (serial/inventory only; EDID hash/model/name never auto-merges), counts normalized `inventory_number` as card strong identity, updates preview/adopt so weak name suggestions require explicit `asset_id` or `create_new:true` (shared printers reused explicitly, strong conflicts cannot be bypassed), and non-destructively flags legacy weak/EDID/name links as `peripheral_link_review` discrepancies with serial/inventory context. From published v0.5.5 (schema 58) to v0.5.6 (schema 59), migration 059 adds PC+slot memory-module identity, merges missing memory facts from duplicate/unchanged incoming snapshots without new history or link changes, carries forward prior memory modules on `collector.smbios_unavailable`, and the migration service backfills existing system observations idempotently from stored gzip snapshots (invalid legacy payloads skipped). Linux agents gain a root-only oneshot fixed-interface SMBIOS helper activated through existing systemd/SysV units while the main service stays unprivileged; DMI permissions are not changed. Back up PostgreSQL and the Vault root key, run the migration job, verify readiness and data, and roll back by restoring the pre-upgrade dump with the matching old image. `tests/org-upgrade-smoke.sh` with `MIRV_UPGRADE_FROM=v0.5.1`/`v0.5.3`/`v0.5.4`/`v0.5.5` (and the retained `v0.5.0`/historical paths) covers populated data, repeated migration, app restart and MCP reads; `tests/agent_pc_upgrade.sh` applies a populated schema-055 database through migrations 056–058, checks preservation, filters virtual NICs on old snapshots and exercises the adoption service; `tests/agent_pc_review_upgrade.sh` and `tests/agent_pc_review_058_upgrade.sh` upgrade populated schema-056/schema-057 databases containing erroneous legacy links, verify cards/links are preserved, expected `peripheral_link_review` discrepancies are created, and strict explicit-choice/candidate/printer behavior; `tests/agent_memory_upgrade.sh` upgrades schema 58 with stored gzip snapshots lacking memory facts, verifies non-destructive backfill, slot identity, unchanged-snapshot recovery and repeat idempotency; `tests/agent-memory-smoke.py` covers memory facts/modules API, unavailable-DMI carry-forward and auth; `tests/agent-smbios-linux.sh` checks the real unprivileged Linux agent plus root helper stand. `tests/agent-pc-adoption-smoke.py` covers the PC workflow, peripherals, conflicts, concurrency, ACL and rollback including distinct-serial, serial-less and inventory-number-only regressions; `tests/agent-pc-e2e.sh` runs the real-agent full Playwright scenario including explicit shared-printer selection and serial-less monitors. The install page serves configured keyless/auto packages; `tests/agent-install-packages-smoke.sh` verifies downloads, headers, embedded server URL/key and real Linux DEB/RPM installs. From published v0.5.0 (schema 51) to v0.5.1 (schema 53), migrations 052–053 only add/replace SQL service functions for Inventory and Runbooks MCP parity; no tables or stored data are rewritten. Back up PostgreSQL and the Vault root key, run the migration job, verify readiness and data, and roll back by restoring the pre-upgrade dump with the v0.5.0 image. `tests/org-upgrade-smoke.sh` covers this path with populated Inventory, stock, Runbooks attachments, agent data, repeated migration, app restart and MCP reads.

## MIRV Agent installers (stage 8)

Linux DEB/RPM packages and the universal `install.sh` (also served from `/api/v1/mirv-agent/artifacts/install.sh`) install the native binary, `mirv-agent` service account, systemd/SysV units and optional preseed `/etc/mirv-agent/bootstrap.json` (0600). Package upgrades preserve configuration and credentials; `apt remove`/`rpm -e` preserve local credentials, while `apt purge`, `mirv-agent uninstall --credentials revoke`, or `MIRV_AGENT_UNINSTALL_CREDENTIALS=revoke rpm -e` removes local credentials/state explicitly. Shell uninstall supports `--uninstall --preserve-credentials|--revoke-credentials`. Local removal is not server-side revocation; revoke the server credential separately through the administrator API/UI (`POST /api/v1/agents/{id}/revoke`).

Windows packages are built by `agent/packaging/windows/build-packages.sh`: a silent `/S` NSIS EXE containing modern and legacy x64 binaries, plus modern/legacy MSI packages for `/qn`. MSI/EXE accept `URL`, `KEY`, `ORG`, `DEPARTMENT`, `LOCATION`, `BOOTSTRAP` and uninstall `REVOKE=1`/`CREDENTIALS=revoke` (local data only); MSI secures/hides properties and passes deferred-action parameters through `CustomActionData`, and uninstall failures propagate as errors. The PowerShell mass-deployment script `install.ps1` downloads the selected artifact from the configured server, verifies its size and SHA-256, writes a protected bootstrap and invokes the installer; no publisher keys/signatures are required. The Windows service `MirvAgent` currently runs as SCM LocalSystem because the accepted #221 update helper inherits the service token and ACLs remain SYSTEM/Administrators; an unprivileged service split needs an approved ACL/privileged-helper design and remains a declared/post-release owner acceptance item. `v0.5.0` was published on 27.12.2026 with these unsigned installers; future release publication remains owner-gated (configured MIRV server is the update/install trust source).

## MIRV Agent admin UI (stage 9, TMS #224)

The embedded React web application includes the authenticated MIRV Agent workspace: agents list and card, registration keys, installation commands, schedules, addressed requests, offline JSON import, the independent changed-state raw snapshot viewer/download (no snapshot-retention control; history is permanent for the agent record lifetime), system-centric discovered devices with one-step PC adoption and readable hardware/peripherals, separate Settings organization policies, discrepancies/stock/composition proposals in global and PC context, and asset-card agent context. It uses the existing session, Origin/CSRF, organization role checks and agent admin/public artifact APIs; there is no additional container, service, port or volume. Raw snapshot viewing requires no asset/candidate binding. Browser smoke coverage is `web/agents-smoke.mjs` (invoked by `tests/compose-smoke.sh`, Chromium and Firefox when `MIRV_FIREFOX_SMOKE=1`); matching, race, conflict, history, stock-confirm and transfer/purge checks are in `tests/agent-matching-smoke.py`. `v0.5.0` is published; future releases remain owner-gated.

## MIRV Agent verification, installation and recovery (stage 10, TMS #225)

Stage 10 adds the verification matrix and results in [agent-verification.md](agent-verification.md), the operator installation/operations/backup/restore/upgrade/update manual in [agent-operations.md](agent-operations.md), validated configuration/bootstrap examples in [`agent/examples/`](../agent/examples/README.md), and updated architecture/ADR/README status. Automated CI covers agent unit/race/vet tests on Go 1.26.12 and Go 1.20.14 legacy, `go mod verify` and vulnerability scan with Go 1.26.12, all four artifact cross-builds, Windows-tagged test compilation for both toolchains, installer package/unsigned-catalog/Linux container e2e incl. unsigned update, release build/exact-image/serve/install negative smoke (TMS #300), generated v0.5.2 manifests with `min_version=0.5.0`, configured package e2e, and Compose/DB/restore/upgrade/browser smoke including populated v0.5.1 (schema 53)/v0.5.3 (schema 56)/v0.5.4 (schema 57)/v0.5.5 (schema 58) upgrades to schema 59, v0.5.0 (schema 51) upgrade to schema 59, schema-055/056/057/058 upgrades via `tests/agent_pc_upgrade.sh`/`tests/agent_pc_review_upgrade.sh`/`tests/agent_pc_review_058_upgrade.sh`/`tests/agent_memory_upgrade.sh`, the real-agent PC adoption Playwright scenario, `tests/agent-smbios-linux.sh`, the `0.5.2 -> 0.5.5 -> 0.5.6` agent upgrade chain, and repeated migration/restart/MCP reads. Real target-OS tests unavailable on tomas (legacy/modern Windows runtime, arm64 host runtime) were not a blocker for the v0.5.0 release decision and remain declared, not confirmed post-release owner practical tests. `v0.5.0` was published on 27.12.2026; future release publication requires explicit owner approval. The manual release workflow builds and verifies the unsigned artifact catalog/image without publisher keys or GitHub secrets, requires an explicit validated `min_version`, and branch pushes never publish releases. Compatibility limits with earlier signed-build agents/bootstrap files are documented in docs/agent-operations.md.

## Reverse proxy, trusted client IPs and agent enrollment rate limits

Agent keyless challenge/enrollment rate limits use the direct TCP peer
(`RemoteAddr`) by default and ignore forwarding headers. Behind a TLS reverse
proxy, configure an explicit comma-separated IP/CIDR allowlist in
`MIRV_TRUSTED_PROXIES` (empty by default = trust no proxy). The value is
validated strictly at startup; host names, zone IDs, unspecified/multicast
addresses and `/0` are rejected and invalid configuration fails startup.

Only requests whose TCP peer matches `MIRV_TRUSTED_PROXIES` may supply
`X-Forwarded-For`. MIRV walks that header from right to left through trusted
proxy hops and uses the first untrusted valid IP; client-supplied values
further left are ignored. Malformed, empty or all-trusted chains safely fall
back to the TCP peer, and `X-Real-IP`/`Forwarded` are always ignored.
Trusting a proxy does not allow an unlisted direct peer to spoof headers, so
keep the app port blocked from direct external access: Compose binds
`${MIRV_BIND:-127.0.0.1}:${MIRV_PORT:-8080}` by default; keep loopback or
firewall the port and expose only Nginx.

Compose passes `MIRV_TRUSTED_PROXIES` to the app service; set it in `.env` or
Portainer stack environment to the exact source address/CIDR the app sees
from the proxy. For local Docker Compose Nginx on the host this is commonly
the network gateway (for example `172.18.0.1/32`); verify with
`docker network inspect <project>_frontend` or use the Nginx container's fixed
address/subnet. Portainer example: add `MIRV_TRUSTED_PROXIES` with value
`172.18.0.1/32`. A narrow CIDR covering only the proxy network is preferable
to a broad private range.

At the trusted edge Nginx should overwrite/clear incoming forwarding headers
for a single-proxy deployment:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Real-IP "";
    proxy_set_header Forwarded "";
}
```

For multiple trusted proxies, each proxy must append its peer
(`$proxy_add_x_forwarded_for`), all proxy addresses/CIDRs must be listed in
`MIRV_TRUSTED_PROXIES`, and MIRV selects the rightmost untrusted client.
Clients sharing one NAT still share the NAT address unless the trusted proxy
supplies distinct client addresses. Apply per-client edge rate limiting at
Nginx if needed; the in-app limits remain bounded and preserve identity
quotas.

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
integration flows have automated local coverage. Real external AI clients
(ChatGPT, LM Studio or equivalent) and the HTTPS reverse-proxy path remain
manual acceptance checks before a production-readiness declaration; see mcp.md for client requirements.

## Manual acceptance before a production-readiness declaration

Automated isolated checks cover local checks, Compose smoke, upgrades from
published releases, PostgreSQL restore and Vault database/key recovery. Before
tagging or announcing a production-ready release, complete on a separate deployment:

- MCP: real external clients (ChatGPT/LM Studio or equivalent Bearer), write,
  ACL denial and revocation, and the HTTPS reverse proxy routing for `/mcp`,
  `/oauth/` and `/.well-known/`.
- CSP: clean-profile browser verification on the deployed image with no CSP
  violations; confirm the previously reported user-visible inline source.
- Portainer: Portainer-only first-run including bootstrap and update/redeploy
  with the migration service, using published GHCR images and persistent volumes.
- UX: desktop and mobile layouts, light/dark themes, keyboard and accessibility,
  RU/EN, and empty/error/loading states.
- Recovery and security: nonempty database and Vault restore on an isolated
  stack, independent root-key backup verification, and independent security review.

## Vault key volume and restore (0.3.0+)

Update the Compose definition (not just the image) to include vault-key:/var/lib/mirv/vault-key and MIRV_VAULT_MANAGED_DIR. Preserve existing external key mounts and configuration. Initialize only a previously empty Vault explicitly in Settings. Keep the key volume separate from database backups. Never use down -v for an existing installation. See vault.md for root rotation and restore requirements. The isolated tests/vault-managed-smoke.sh check covers a nonempty database restored with a separate key backup, rejection of missing/corrupted/wrong keys, and authenticated offline root rotation without changing ciphertext.
