# M.I.R.V. 0.5.5 — final PCI BDF and explicit peripheral identity (release notes)

Status: prepared for release `v0.5.5` (schema 58) on top of published
`v0.5.4` (schema 57). `v0.5.4` is the latest published release until the exact
commit passes CI and the manual `Release` workflow succeeds with
`operation=publish` and `min_version=0.5.0`; branch pushes never publish
releases. This is a development release, not a production-readiness guarantee.

## Fixes

- **Linux GPU symlink fallback.** `pciAddressFromPath` now uses the final PCI
  BDF endpoint on the device path instead of the first component. Two
  identical GPUs behind one upstream bridge without `PCI_SLOT_NAME` remain
  distinct; repeated links to the same endpoint still deduplicate. Covered by
  a nested-bridge collector test.
- **Peripheral strong identity.** `peripheral_asset_has_strong` now counts the
  card's own normalized `inventory_number` in addition to serial and linked
  strong observations. Automatic peripheral reuse is limited to definitive
  serial/inventory strong matches; EDID hash alone, model or name is not a
  unique physical identity and never triggers automatic global merging.
  `peripheral_strong_match` no longer treats `edid_hash` as automatic proof.
- **Explicit peripheral choice (migration 058).** Published migrations 056 and
  057 are not edited. Same-model monitors and other individual peripherals
  without a serial/strong ID no longer merge by model/name: their name
  candidates are explicit suggestions (`action=ambiguous`) and adoption
  without a choice is rejected atomically. The operator can select an existing
  card (`asset_id`, validated for organization/type/manufacturer/strong-ID
  conflict/compatibility) or explicitly create a new card (`create_new=true`
  on the peripheral item). `create_new` cannot bypass an existing definitive
  strong candidate. Idempotency, optimistic version, ACL and rollback are
  preserved.
- **Shared-printer reuse without false proof.** A serial-less shared printer
  card (without serial/inventory strong identity) can still be selected
  explicitly from its candidate suggestion and linked to multiple PCs, with
  concurrent explicit reuse atomic and one card preserved. One printer model
  alone is never sufficient proof of shared physical identity; a card with
  only an inventory number is strong and is not name-matched automatically.
- **Non-destructive legacy-link review.** Migration 058 reports active
  weak-name, EDID-only and weak-to-inventory-number links as open `accounting`
  discrepancies with `details.reason=peripheral_link_review` and issue/serial/
  inventory context. Existing cards, links and history are untouched; valid
  strong serial links are not flagged. RU/EN discovered views display the
  explanation. Migration 058 is safe to repeat without duplicate open
  discrepancies.
- **Documentation/release notes.** README, agent/deployment/architecture/ADR
  and verification docs now reference schema 58, migration 058 and v0.5.5;
  outdated release notes status formulations were corrected to reflect
  already published releases.

## Verification

- Root and agent Go tests/vet/race on Go 1.26.12 and legacy Go 1.20.14;
  Windows-tagged test compilation, Windows and arm64 cross-builds.
- `tests/agent_pc_review_058_upgrade.sh`: populated schema-057 (0.5.4) DB with
  weak-name, EDID-only, inventory-number-only and valid strong links upgraded
  through migration 058; all cards/links preserved, expected open
  `peripheral_link_review` discrepancies created, strong-helper/candidate/
  preview/privilege checks and repeat migration verified.
- Updated `tests/agent_pc_review_upgrade.sh` (schema 056 to 058),
  `tests/agent_pc_upgrade.sh` (schema 055 to 058), schema/restore/org upgrade
  smoke and `MIRV_UPGRADE_FROM=v0.5.4` in CI/release workflows.
- `tests/agent-pc-adoption-smoke.py`: distinct monitor serials, two identical
  serial-less monitors (with shared EDID and without any strong ID), explicit
  `create_new`, explicit strong conflict/type/organization/ACL/atomic
  rollback, card with `inventory_number` only, shared-printer explicit reuse
  (including concurrency), repeated snapshots and acceptance.
- `tests/agent-pc-e2e.sh` + `web/agent-pc-smoke.mjs` in Chromium and Firefox:
  full real-agent scenario plus explicit shared-printer candidate selection and
  serial-less monitor cards (EDID and weak explicit create-new).
- Full local `MIRV_FIREFOX_SMOKE=1 ./tests/compose-smoke.sh` and exact-SHA CI.

## Upgrade

`v0.5.4` is schema 57; `v0.5.5` is schema 58. Back up PostgreSQL and the
protected Vault root key, run the one-shot migration job, verify readiness and
existing agents/Inventory data, then review **Discovered devices ->
Discrepancies and proposals** for open `peripheral_link_review` entries. No
cards or links are changed automatically. Windows and arm64 runtime hosts
remain unavailable on `tomas`; cross-compilation, Windows-tagged test
compilation and package/static checks are automated.
