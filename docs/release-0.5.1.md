# M.I.R.V. 0.5.1 — MCP parity and Runbook attachment deletion (release notes)

Status: prepared for patch release `v0.5.1` from `main`; **not published yet**.
`v0.5.0` (tag `v0.5.0`, schema 51, published 2026-12-27) remains the latest
published release. Publication of `v0.5.1` requires green CI on the exact
main commit and explicit owner approval; branch pushes never publish releases.
This is a development release, not a production-readiness guarantee.

## Changes since 0.5.0

- **Inventory MCP parity** (migration 052; no table or stored-data changes):
  explicit-organization component target candidates, paginated expiring
  software through a shared REST/MCP service, link candidate search and
  pre-pagination filters, history actor type and explicit duplicate-identifier
  errors. Read-only and writable MCP credentials keep their scopes, ACL checks,
  idempotency and audit.
- **Stock and component MCP management**: stock read/detail/lots/history and
  stock operations (`write_stock`), plus component lifecycle operations through
  the existing Inventory services with version checks, request keys, explicit
  organization scope and audit. Vault links and secret values remain excluded.
- **Runbooks MCP parity** (migration 053; SQL service functions only, no
  Runbooks table or stored-data rewrite): collection/document lifecycle moves,
  archive/restore, templates, attachment list/read/upload/delete and revision
  history through the existing Runbooks service layer, ACL, audit, versioning
  and idempotency. Attachment deletion uses a shared server service; current
  and historical Markdown links are never checked or rewritten.
- **Runbook attachment deletion UI**: in the document editor delete a single
  attachment, select multiple or all attachments of the current Runbook, and
  delete the selected files after an explicit confirmation showing the count.
  Cancel is a no-op; deletion is physical, the list updates without reload and
  unsaved editor text is preserved. RU/EN, light/dark, mobile and browser tests
  are included.
- **Release and upgrade engineering**: `build-release.sh` now requires an
  explicit validated `--min-version` (not newer than the release version), and
  the manual release workflow requires a validated `min_version` input for
  `publish`. For `v0.5.1` the manifest declares `min_version=0.5.0`, so an
  installed `0.5.0` agent can self-update to `0.5.1`; the agent-side version
  and downgrade/rollback checks are unchanged. A permanent regression test
  upgrades the real published `v0.5.0` (schema 51) to schema 53 with populated
  Inventory, stock, Runbooks attachments and agent data, re-runs migration,
  restarts the app and verifies MCP reads.

No new services, brokers, protocol changes or production-readiness claims are
introduced. No Vault secret values, credentials or token hashes are exposed
through MCP.

## Upgrade from 0.5.0

`v0.5.0` is schema 51; `v0.5.1` is schema 53. Migrations 052–053 add/replace
SQL service functions only and do not rewrite tables or stored data. Before
updating, retain a PostgreSQL dump and a separate protected Vault root-key
backup, keep existing volumes and passwords, and let the one-shot migration
service complete before app readiness. Existing `v0.5.0` MCP credentials keep
their scopes and gain access to the new tools within their rights; review or
revoke credentials if that access is unintended. Keep the migration service
recreated/run on every upgrade (Compose or the authorized Portainer workflow).

Migrations are forward-only; do not start an older binary on the newer schema.
The supported rollback is restoring the pre-upgrade dump with the `v0.5.0`
image and matching Vault key. Do not downgrade in place.

Agent artifacts published with `v0.5.1` declare `min_version=0.5.0`: update the
server image first so its embedded unsigned catalog is available, then use the
normal configured-server update flow for installed `0.5.0` agents. Agents
below the declared minimum still fail with `min_version_not_met`; earlier
signed-build agents still require a manual reinstall/package upgrade as
documented in [docs/agent-operations.md](agent-operations.md).

## Verification

Automated checks include:

- `tests/org-upgrade-smoke.sh` with `MIRV_UPGRADE_FROM=v0.5.0` (in CI and the
  release workflow) from the published `v0.5.0` image to schema 53:
  populated Inventory assets/composition/history, stock item/lot quantity,
  Runbook document/revisions/attachment bytes, agent registration/credential/
  snapshot/policy/audit/request data, duplicate organizations and tokens are
  preserved; repeated migration exits cleanly; app restart becomes ready; MCP
  reads of collections/documents, assets, stock, agents and attachments pass.
- `tests/agent-release-smoke.sh`: generated `v0.5.1` manifest/artifacts have
  `min_version=0.5.0`; missing/malformed/too-new minimum values are rejected
  before building; exact image serving/install checks run against the staged
  catalog; static workflow guardrails ensure the release workflow stays manual.
- `tests/agent-installer-smoke.sh`: isolated `0.5.0 -> 0.5.1` self-update from
  the configured server (version/hash/restart, `.previous` 0.5.0, preserved
  config/credential/agent_id), negative checksum update and negative
  `min_version=0.5.1` update (`min_version_not_met`, no download); Go unit
  tests keep the incompatible-minimum, downgrade and rollback scenarios.
- Existing Compose/DB/restore/Inventory/stock/Runbooks/MCP/agent/browser checks
  continue to cover the merged changes. CI must be green on the exact commit
  before the owner approves publication.

See [docs/agent-operations.md](agent-operations.md),
[docs/agent-verification.md](agent-verification.md),
[docs/deployment.md](deployment.md) and [docs/mcp.md](mcp.md). Previous
release state is recorded in [docs/release-0.5.0.md](release-0.5.0.md).
