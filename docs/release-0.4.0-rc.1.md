# M.I.R.V. 0.4 — Inventory (0.4.0-rc.1 release notes)

Status: `v0.4.0-rc.1` is published as the latest development release from
commit `525bbc9d99934fe1d77c0ff273c972f9dffdd1b1` (tag `v0.4.0-rc.1`).
Published images: `ghcr.io/mirivlad/mirv:v0.4.0-rc.1` and the `latest` alias
created at publication. The `inventory-0.4` branch contains post-rc.1 test
coverage (`tests/stock_transfer_smoke.py` and normal package resolution for
Playwright in the prototype tests) and documentation updates that are not in
the rc.1 image. No final `v0.4.0` tag or release exists yet; the final release
requires green final CI, practical acceptance and explicit owner approval.

## New capabilities

- Organization-scoped asset cards (physical, virtual, network, peripheral,
  components and software), independent placement, condition, accounting,
  obsolescence and physical disposition, optional directory references.
- Atomic component installation, direct swap, removal and disposal; assembly
  moves and explicit inclusion/retention decisions on disposition.
- Quantitative stock, lots, exact decimal balances, FIFO or selected lot,
  receive, consume, return, move, adjustment, disposal and conversion of one
  piece to an individual component. Low-stock warnings.
- Cross-organization transfer of assets/assemblies and quantities; the
  destination stock item is created automatically if no active match exists.
- Optional license version/type/seats/expiry and expiry alerts.
- Portable CSV/XLSX creation and export of up to 1000 active standalone cards
  per organization, with preview rollback and atomic batch validation.
- Related software/device, Runbooks and Vault records, live independent ACL,
  direct navigation and metadata-only Vault link.
- Inventory and stock MCP tools with explicit organizations, credential
  scopes, versions, idempotency, cross-scope checks and historical filtering.
  Vault links and secret values are not exposed through MCP.

No accounting documents are introduced. CSV/XLSX is not a full data backup:
stock lots, installed components/assemblies, directory references, history
and archived or disposed items are outside the portable exchange. Device
associations are records of installations, not enforcement. A single level
of physical composition is supported. Automatic discovery, external system
links and agent integration are planned for later versions.

## Upgrade and recovery

Existing general MCP organization-scoped credentials retain their scopes and
can access the newly added Inventory tools within those rights. The legacy
OAuth scope names are retained for client compatibility. Review/revoke older
credentials if Inventory access is not intended. No Vault-value access is added.

Before updating, retain a PostgreSQL dump and a separate protected Vault
root-key backup, following [deployment](deployment.md) and [Vault](vault.md).
Use the published versioned image `ghcr.io/mirivlad/mirv:v0.4.0-rc.1` (or the
final versioned tag once released). Run the one-shot migration service before
application startup; migrations are transactional/checksummed. Inventory
migrations 025–034 are additive; do not start an older binary on a newer
schema. To roll back, restore the matching pre-upgrade database and Vault key
with the old image, rather than attempting to downgrade the schema in place.

## Verification and final CI

Automated coverage includes Go tests/vet, race and `govulncheck`, frontend
build/audit, isolated Vault database integration, Compose smoke with
Chromium/Firefox UX checks, upgrade tests from published releases (including
v0.3.0), PostgreSQL dump/restore with nonempty asset, linked component, typed
link, stock lot and attachment data, database outage/recovery, and independent
Vault database/key restore with offline root rotation. The final CI run must
be green on the exact final commit before tagging; the release workflow
requires a successful CI push run for that commit and only runs manually via
`workflow_dispatch` on `refs/heads/main`.

## Remaining manual acceptance before 0.4.0 final

- MCP: verify real external clients (ChatGPT/LM Studio or equivalent Bearer
  client), write/ACL/revocation behavior and the HTTPS reverse proxy path
  (`/mcp`, `/oauth/`, `/.well-known/`), including credentials and redirects.
- CSP: confirm the deployed image in a clean browser profile has no CSP
  violations; local strict-script/font and Firefox smoke checks are green, but
  the original user-visible inline SHA-256 report still needs confirmation on
  the deployed build.
- Portainer: validate a Portainer-only first-run (including bootstrap) and
  update/redeploy workflow with the migration service; the automated Compose
  tests do not replace this check.
- UX: accept desktop and mobile layouts, light/dark themes, keyboard and
  accessibility behavior, RU/EN languages and empty/error/loading states on a
  separate deployment, including upgrade from v0.3.0.
- Recovery and security: restore nonempty linked database and Vault data on
  an isolated stack, verify the independent Vault key backup/rotation, and
  complete independent security review.
