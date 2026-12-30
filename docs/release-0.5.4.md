# M.I.R.V. 0.5.4 — repeat-review fixes for GPU/disk identity and peripheral adoption (release notes)

Status: published release `v0.5.4` (tag `v0.5.4`, schema 57, published
2026-12-30) on top of published `v0.5.3` (schema 56). Publication used the
manual `Release` workflow with `operation=publish` and `min_version=0.5.0`;
branch pushes never publish releases. This is a development release, not a
production-readiness guarantee. Peripheral matching was tightened further in
`v0.5.5` (schema 58): name/EDID-only suggestions never auto-merge and require
explicit choice; see [release-0.5.5.md](release-0.5.5.md).

## Fixes

- **Linux GPU identity.** The collector no longer deduplicates GPUs by PCI
  vendor/device (`pciID`), which merged two identical cards installed in
  different physical slots. It deduplicates DRM nodes by physical PCI BDF
  (`PCI_SLOT_NAME` from the sysfs PCI uevent, with the resolved device symlink
  as fallback); repeated DRM nodes for one physical GPU still collapse to one
  entry, while nodes without a PCI address remain separate instead of being
  merged by model/vendor and device ID.
- **Windows disk matching.** `Win32_DiskDrive` objects are joined to
  `MSFT_PhysicalDisk` records only by a non-placeholder serial number that is
  unique on both WMI lists. WMI list order, model name and size are never used
  as identity. Missing, model-only or ambiguous serials leave the
  `Win32_DiskDrive` model, serial, size and interface untouched rather than
  borrowing another disk's data; reverse-order unique-serial matching is
  covered by tests.
- **Peripheral identity and explicit adoption targets (migration 057).**
  Published migration 056 is not edited. Strong serial/inventory identity now
  takes precedence: two LG 24EA53 monitors with different serials are separate
  standalone assets and are never merged by model/name. Name-based reuse is
  allowed only when the observation has no strong identifier and the target
  card has no strong identity (serial or linked strong observation), so
  reliable shared-printer reuse on serial-less cards remains intact. Explicit
  target selection validates organization, asset type/type compatibility,
  manufacturer, strong-identifier conflicts and compatibility, and stays
  atomic with idempotent retry and ACL enforcement.
- **Non-destructive legacy-link review.** Migration 057 scans active peripheral
  links created by 0.5.3 and records an open `accounting` discrepancy with
  `details.reason=peripheral_link_review`, the issue code and observed/target
  serials when the link violates the new rules. Existing cards, links and
  history are not unlinked, deleted or rewritten automatically. The RU/EN
  discovered-device views display the explanation and serial context so an
  operator can acknowledge the discrepancy or resolve the link manually.
- **Regression coverage.** Collector tests (including two identical GPUs in
  different slots and reversed/ambiguous Windows disk order), Windows-tagged
  compilation/cross-build, API regressions for distinct monitor serials,
  repeat/idempotent acceptance, explicit target conflict/type/organization/ACL
  and atomic rollback, schema-056 to 057 upgrade preservation and discrepancy
  detection, full real-agent Playwright scenario extended with distinct-serial
  monitor cards, and exact-SHA CI.

## Verification

- Root and agent Go test/vet/race, agent Windows-tagged compilation/cross-build
  with pinned Go 1.26.12 and legacy Go 1.20.14, Linux arm64 build.
- `tests/agent-pc-adoption-smoke.py`: existing PC workflow/peripheral/conflict/
  concurrency/ACL/rollback suite plus `REVIEW-DISTINCT-1`/`REVIEW-DISTINCT-2`
  same-model monitor regressions and explicit target checks.
- `tests/agent_pc_review_upgrade.sh`: populated schema-056 database with an
  erroneous same-model link upgraded through migration 057; cards/links/serials
  preserved, open `peripheral_link_review` discrepancy with serial context,
  candidate matching and shared-printer reuse verified.
- `tests/agent_pc_upgrade.sh` (schema 055 to 057), `tests/schema-smoke.sh`,
  `tests/inventory_identity_upgrade.sh`, `tests/org-upgrade-smoke.sh` with
  `v0.5.3` (and preserved historical paths), full `tests/compose-smoke.sh`.
- `tests/agent-pc-e2e.sh` + `web/agent-pc-smoke.mjs` in Chromium/Firefox:
  full real-agent scenario plus same-model distinct-serial monitor creation
  and reuse without duplicates.
- Windows and arm64 runtimes remain unavailable on `tomas`; only
  cross-compilation, Windows-tagged test compilation and package/static checks
  are automated. Unprivileged Linux agents continue to report unavailable DMI
  module details honestly.

## Upgrade

`v0.5.3` is schema 56; `v0.5.4` is schema 57. Back up PostgreSQL and the
protected Vault root key, run the one-shot migration job, verify readiness and
existing agents/Inventory data, then review **Discovered devices ->
Discrepancies and proposals** for open `peripheral_link_review` entries. No
cards or links are changed automatically by migration 057.
