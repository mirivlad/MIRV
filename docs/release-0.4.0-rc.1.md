# M.I.R.V. 0.4 — Inventory (release candidate notes, draft)

Candidate branch: inventory-0.4. No tag or published image is implied by
this document. The actual build version, commit and build time come from the
release pipeline.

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
Use the published versioned image once the candidate is released. Run the
one-shot migration service before application startup; migrations are
transactional/checksummed. Inventory migrations 025–034 are additive; do
not start an older binary on a newer schema. To roll back, restore the
matching pre-upgrade database and Vault key with the old image, rather
than attempting to downgrade the schema in place.

## Candidate gates

- Actual upgrade from v0.3.0; fresh deploy and repeated migration.
- Go tests/vet, browser builds, isolated Compose smoke (Chrome & Firefox),
  RU/EN, dark/light and mobile checks, CSP, ACL, type and row validation.
- PostgreSQL restore with nonempty asset, linked component, typed link and
  stock lot; Vault recovery with a nonempty linked record.
- Verify CI and published image metadata/tag before announcing a release;
  practical user acceptance on a separate deployment before 0.4.0 final.
