# M.I.R.V. 0.5.6 — Linux operational memory collection and recovery (release notes)

Status: prepared for release `v0.5.6` (schema 59) on top of published
`v0.5.5` (schema 58). `v0.5.5` is the latest published release until the exact
commit passes CI and the manual `Release` workflow succeeds with
`operation=publish` and `min_version=0.5.0`; branch pushes never publish
releases. This is a development release, not a production-readiness guarantee.

## Fixes

- **Privileged local SMBIOS helper.** A minimal root-only oneshot
  `mirv-agent smbios-collect` subcommand reads the fixed
  `/sys/firmware/dmi/tables/DMI` table and returns only Type 17 memory module
  facts through the fixed `/var/lib/mirv-agent/smbios-request` request and
  `/run/mirv-agent-smbios/result.json` result (root:mirv-agent `0640`, atomic
  temp+rename, nonce per collection, idempotent). It has no network access,
  no arbitrary paths or commands and no general CLI flags. The main agent
  service stays unprivileged; host DMI permissions are not changed. Systemd
  uses `mirv-agent-smbios.path` + `mirv-agent-smbios.service`; SysV uses
  `/etc/init.d/mirv-agent-smbios`. DEB/RPM, `install.sh`, upgrade and removal
  include the new templates; self-update refreshes units from the installed
  new binary and starts the helper watcher without manual actions or loss of
  registration. If the helper or DMI is unavailable the collector emits
  `collector.smbios_unavailable`, and the server does not mark previously
  observed memory modules as missing.
- **SMBIOS Type 17 parsing.** Fixed double-NUL string terminators for
  structures without strings, empty slot skipping, `0x8000` KiB size encoding,
  `0x7FFF` extended size, `0xFFFF`/invalid unknown sizes without aborting the
  whole table, and real modules without manufacturer/serial/asset tag. Memory
  module observation identity is stable within PC and slot (`locator`/`bank`),
  even when vendor/serial data is absent. No modules are invented.
- **Installed memory vs OS MemTotal.** The PC card always renders the RAM
  section, shows installed memory from real module sizes separately from
  OS-available `MemTotal`, never renders an unknown total as zero and explains
  when module details are unavailable (RU/EN, desktop/mobile, light/dark).
- **Server recovery (migration 059).** Published migrations 037–058 are not
  edited. Migration 059 adds slot identity and fills missing
  `memory_total_bytes`/`memory_modules` facts from incoming observations on
  duplicate/receipt/unchanged snapshot paths without new history rows, link
  changes or destructive operations. The migration service also backfills
  existing system observations idempotently from stored gzip snapshots
  (malformed legacy payloads are skipped) and preserves existing links and
  snapshot history; repeated migration is a no-op for already complete data.
- **Regression coverage.** Collector parser/helper tests; isolated
  unprivileged Linux stand with root helper (fresh nonce, failure diagnostic,
  permissions, uninstall); `tests/agent_memory_upgrade.sh` (backfill,
  unchanged snapshot, links, repeat); `tests/agent-memory-smoke.py` (API,
  slot identity, unavailable-DMI carry-forward, auth); Playwright memory-only
  RAM section and EN/RU/dark/narrow checks; existing Windows collector,
  installer and release smoke checks.

## Verification

- Root and agent Go tests/vet/race on Go 1.26.12 and legacy Go 1.20.14;
  Windows-tagged compilation and Windows/arm64 builds.
- Focused Compose smoke, schema 59/RLS/upgrade checks, v0.5.5 upgrade,
  agent install/package/update smoke, exact-SHA CI and release workflow
  exact-image smoke.

## Upgrade

`v0.5.5` is schema 58; `v0.5.6` is schema 59. Back up PostgreSQL and the
protected Vault root key, run the one-shot migration job, verify readiness
and existing agents/snapshots/links, then upgrade agents through the normal
release package/installer or self-update. Existing registration is preserved;
a restart of the agent after update is automatic. Real owner acceptance on
the work PC scheduled for 11 January is not considered completed by this
release.
