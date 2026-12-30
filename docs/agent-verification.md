# MIRV Agent — verification report (TMS #225 and revised TMS #300)

Tasks: TMS #225 «MIRV Agent, этап 10 — верификация, документация и готовность к
релизу» and TMS #300 «MIRV 0.5.0 — сборка и распространение агентов через
сервер MIRV» (architecture revision by owner 27.12.2026). Branch
`agent-0.5-control`, PR #10. Exact final commit SHA and CI result are tracked
in TMS #300 and PR #10 checks.

Status: implementation and automated checks are complete for the revised
architecture. The configured MIRV server is the trust source for installation
and updates; publisher signing, embedded keys, key rotation and GitHub Actions
signing secrets are not used. `v0.5.1` was published on 29.12.2026 (tag `v0.5.1`, schema 53); future release
publication remains an explicit owner gate and branch pushes never publish
releases. `v0.5.4` and `v0.5.5` were published on 30.12.2026 (schema 57/58). The current
branch is schema 59 (agent foundation 035–048, Inventory identity 049–050,
unsigned artifact catalog 051, Inventory MCP parity 052, Runbooks MCP parity
053, keyless enrollment approval 054, inventory status links 055, PC adoption
056, peripheral review fixes 057, explicit peripheral identity fixes 058 and
Linux memory facts recovery/helper integration 059) and is prepared for
`v0.5.6` on top of `v0.5.5`.

## TMS #352 — 0.5.2 acceptance verification

- Installation page/config packages: `tests/agent-install-packages-smoke.sh`
  (run against the built release image) verifies install options, all seven
  keyless and automatic package downloads with `no-store` headers, no key in
  URLs/filenames, patched Windows EXE/MSI bootstrap extraction and NSIS CRC,
  arm64 DEB/RPM metadata/bootstrap, keyless DEB service pending → admin
  approval → inventory → manual inventory, automatic-key DEB immediate
  enrollment with no retained key/config/arg leakage, and keyless RPM
  pending/approval/inventory; a full-pending-queue initial 429 scenario
  verifies protected pending state/`retry_at`, service start/restart without
  early retry, automatic Retry-After retry, approval, first inventory and no
  duplicate identity/agent. The installer smoke checks MSI hidden
  properties/custom actions, package embedded-bootstrap placeholders, existing
  binary/DEB/RPM preseed, upgrade, `0.5.1 -> 0.5.2` update preserving
  config/credentials/`.previous`, and update negative checks. Its package API
  tests also cover invalid/revoked/expired/exhausted keys, org mismatch,
  unbound instance `organization_required`, organization-key resolution and
  no key in URL/filename/headers.
- Keyless registration/security: `tests/agent-smoke.py` verifies Ed25519
  proof-of-possession with short-lived one-time challenges, replay before and
  after approval, parallel replay, signature-field/capabilities tampering,
  foreign challenge, simulated lost-response retry preserving agent_id,
  revoked/rejected refusal, active credential preservation, weak/non-canonical
  Ed25519 public-key rejection at challenge and enrollment, foreign-public-key
  challenge/invalid-signature/replay floods not consuming victim quota with
  legitimate registration afterwards, TCP-peer IP rate limits with spoofed
  forwarding headers ignored for untrusted peers, trusted reverse-proxy
  client IP selection (explicit `MIRV_TRUSTED_PROXIES`, right-to-left chain,
  malformed fallback, IPv4/IPv6), bounded Retry-After/`retry_at` persistence
  for first challenge/enroll and repeated polling 429 with the same identity
  and terminal rejection, pending queue coalescing/approve/reject and org
  authorization, same-agent credential reissue, no duplicate agents, key-mode
  preservation and request-specific inventory result links.
  `tests/schema-smoke.sh` covers expired challenge rejection in SQL, 24h
  pending TTL cleanup preserving approved/rejected records, stale identity
  re-registration, rejected non-revival, concurrent atomic queue-cap
  enforcement near 500, and valid identity quota/replay/concurrency behavior
  (`enroll_keyless` allows 240 then rejects, replay leaves attempts unchanged,
  concurrent near-limit calls accept exactly one and consume one challenge).
  `tests/compose-smoke.sh` runs `tests/trusted-proxy-smoke.py` after
  recreating only the app with an explicit trusted proxy allowlist, verifying
  different client IPs behind one proxy, one-client exhaustion not blocking
  another, IPv4/IPv6, rightmost chain and malformed-header peer fallback, and
  enroll failure buckets. `tests/agent-install-packages-smoke.sh` verifies a
  real Linux keyless DEB initial enroll 429 preserves protected pending state
  and service across restart, retries automatically after Retry-After, then
  approves and completes the first inventory with one identity/agent and no
  duplicates. The hourly agent worker reuses `enroll_cleanup`.
- Pending queue pagination and existing-key UI: `tests/compose-smoke.sh`
  seeds >100 pending entries; `web/agents-smoke.mjs` processes entries beyond
  the first page in Chromium and Firefox, and verifies reusing an active key
  after reload, protected input/no browser storage/URL leakage, org mismatch,
  invalid/revoked/exhausted keys, explicit unbound-instance organization
  selection and package downloads against published packages or deterministic
  route-mocked package metadata/API responses in the PR smoke image. Additional
  UI checks cover pending/failed requests never borrowing the previous
  snapshot, separate last-successful/current links and direct opening of the
  linked snapshot.
- Inventory failure regression and UI: Go tests cover non-nil observation
  identifier arrays; SQL normalization accepts legacy `null`; real Linux
  snapshot upload/processing is verified in keyless e2e and configured package
  tests; `web/agents-smoke.mjs` verifies pending approval queue UI with
  independent pagination, simplified install page/no artifact table,
  inventory failure reason, manual retry success, pending/failed isolation
  and separate last-successful/current snapshot/asset/discovered links,
  localized history without raw event codes, desktop/mobile, light/dark,
  keyboard and RU/EN. Connection status is not treated as inventory success.
  `tests/agent-smoke.py` verifies result linking by `result.sample_id` within
  org/agent scope, unchanged-content dedup receipts without extra snapshots,
  older snapshot links after later delivery, pending/failed unlinked fields,
  unknown/other-agent samples honestly unlinked and direct snapshot access.
- Upgrade and credentials: `tests/org-upgrade-smoke.sh` with
  `MIRV_UPGRADE_FROM=v0.5.1` upgrades published schema 53 to schema 55 with
  populated agent/Inventory/stock/Runbooks data, repeat migration, restart and
  MCP reads; `v0.5.0` (schema 51) and historical paths remain. Agent
  package/self-update tests cover `0.5.1 -> 0.5.2` preserving config,
  credentials and `.previous`.
- Windows and arm64 runtime installation are explicitly unverified on tomas
  (no Windows/arm64 host); package structure/extraction/cross-compilation are
  automated, while real target-OS checks remain post-release owner tests.
- Release gate: PR prepared after self-review; release publication requires
  independent review, green CI on the exact commit and explicit owner
  approval. No release was published by this task.

## TMS #380 — 0.5.3 first PC inventory and hardware quality verification

- Collector quality (`agent/internal/collector/hardware_quality_test.go` and
  existing collector tests): virtual NIC/block-device filtering, placeholder
  chassis/vendor filtering, stable CPU maximum frequency and state-hash
  insensitivity to frequency scaling, disk model/serial fallbacks (including
  `/dev/disk` identifiers), optional `pci.ids` GPU naming without `lspci` or
  new runtime dependencies, and Windows physical-disk fallback/virtual-NIC
  classification. No privilege escalation or cryptographic registration/update
  changes. Linux collection was exercised by the real-agent e2e container;
  Windows-tagged packages compile with both pinned toolchains and Windows
  runtime remains explicitly unverified on `tomas`.
- Server/observations (`cmd/mirv/agent_test.go`): virtual NICs excluded from
  weak identifiers/material observations, memory total/modules facts,
  CPU-frequency and virtual-NIC state-hash normalization; existing snapshot
  tests updated and passing. Migration 056 adds classification/triggers,
  in-place primary host fields, host<->peripheral links, adoption
  preview/adopt functions and asset agent context with schema/RLS/privilege
  checks in `tests/schema-smoke.sh`.
- API acceptance (`tests/agent-pc-adoption-smoke.py`, invoked by
  `tests/compose-smoke.sh`): real working-PC fixture with B650M K, Ryzen 7
  7700, KINGSTON/MSI disks, GPUs, monitors (24EA53/VE258), HP LaserJet P1005,
  keyboard/mouse/ITE/VITA virtual NICs and no strong IDs/no RAM modules;
  system grouping and readable details; preview and one-confirmation adoption
  with inventory number and employee; internal components as primary inventory
  without stock movements; standalone monitor/printer links (optional
  inventory numbers), observed/selected keyboards/mice, shared-card reuse,
  ambiguity handling and no invented serials; unchanged rescan no duplicates;
  weak-ID manual warning/durable binding and safe reinstall/relink; strong-ID
  match/conflict refusal; duplicate idempotent and concurrent adoption;
  rollback on invalid inventory number/conflict; SSD move proposal without
  duplicate card; >100 systems pagination; org isolation/ACL (viewer/foreign
  org); old-snapshot virtual NIC filtering without history deletion.
- UI/Playwright (`tests/agent-pc-e2e.sh` + `web/agent-pc-smoke.mjs`, invoked by
  `tests/compose-smoke.sh`): real Linux agent native `mirv-agent install`
  inside an isolated unprivileged container, registration, snapshot delivery,
  agent card request result -> snapshot and discovered system, one-PC card
  with readable configuration/peripherals, one-step acceptance with inventory
  number/employee/department/location/custodian, direct asset card with
  composition, employee/location, connected agent context and snapshot
  history, navigation back to the system and forward, unchanged rescan
  keeping one snapshot/card/component set, RU/EN, desktop and 390px narrow
  viewport with no horizontal overflow, CSP/console errors clean. Screenshots
  `01-before-accept.png`, `02-accept-form.png`, `03-after-accept.png`,
  `04-narrow-asset.png` and `05-narrow-adoption-form.png` are produced by the
  test (default gitignored `.work/agent-pc-screenshots`).
- Independent review hardening (2026-12-30, owner-authorized self-verification
  before merge/release): adversarial API checks on a fresh isolated stack
  covered session/CSRF/Origin negatives, viewer/editor/foreign-org ACL,
  archived-org denial, directory scope/kind/archive validation, mandatory
  optimistic `version >= 1`, atomic rollback (including duplicate peripheral
  inventory numbers and retry with the same failed key), strong-match/wrong
  target/link guards, ambiguous peripheral explicit choice, concurrent
  same-key/different-key adoption, competing inventory-number race, shared
  peripheral reuse race, changed-rescan reconciliation proposals, audit without
  secrets, legacy 0.5.2 monitor-card reuse, schema-055 upgrade and real v0.5.1
  upgrade. Two defects were found and fixed before publication: `version=0`
  could bypass optimistic checks, and legacy component-typed monitor cards were
  offered as reuse candidates but rejected on adopt (now reused via
  `mirv_inv.links` without rewriting the card; legacy component monitor/
  peripheral cards remain outside internal reconciliation). Preview reload now
  disables submit while loading. Playwright additionally verifies duplicate
  inventory UI error/rollback, fixture readable configuration/peripherals,
  optional peripheral selection, narrow adoption form, EN/dark link-existing
  flow, physical-only NIC display and asset-card context; it passes in
  Chromium and Firefox. The schema-055 upgrade test now also reuses and links a
  legacy monitor card and verifies asset context.
- Upgrade/compatibility (`tests/agent_pc_upgrade.sh`, `tests/schema-smoke.sh`,
  `tests/inventory_identity_upgrade.sh`): populated schema-055 (0.5.2)
  database upgraded to 056 preserves existing manual/primary cards, links,
  history, policies, observations/snapshots and audit; old snapshots filter
  virtual NICs and legacy PC adoption works through the new service. Existing
  `tests/org-upgrade-smoke.sh` paths were updated for schema 56.
- Regression checks: `go test ./...` (server + agent via pinned Docker Go
  1.26.12), agent `go vet`/race where available, Windows-tagged compilation,
  frontend `npm run check && npm run build`, schema/RLS/migration smoke,
  existing `agent-smoke.py`/`agent-matching-smoke.py`/browser tests,
  restore/upgrade smoke and full `tests/compose-smoke.sh`. Final commit SHA,
  CI status and PR link are recorded in TMS #380/PR checks; this task leaves
  TMS #380 open and publishes no release.
- Declared limitations: Windows runtime and arm64 runtime installation are
  unavailable on `tomas` (cross-compilation/package inspection and
  Windows-tagged test compilation only); unprivileged Linux agents do not read
  SMBIOS DMI, so RAM module details/DMI serials remain honestly unavailable
  unless supplied by other OS sources. No production data or service is
  touched by verification.

## TMS #380 repeat-review rework — 0.5.4 verification

- **Collectors:** `TestLinuxGPUCollectorDeduplicatesByPhysicalPCIBDF` covers
  repeated DRM nodes of one physical GPU (deduplicated), two identical GPUs
  in different PCI slots (both retained, including sysfs link fallback), and
  no-BDF nodes remaining distinct instead of collapsing by vendor:device.
  `TestWindowsDiskMatchingRequiresProvableUniqueSerial` covers reversed WMI
  list order matched only by unique serial, missing/model-only identifiers,
  duplicate serials on either list and untouched Win32_DiskDrive model/serial
  fields. Existing `TestWindowsCollectorVirtualNICAndDiskFallback` now asserts
  missing serial does not borrow MSI model/serial. Tests compile with Go
  1.26.12 and legacy Go 1.20.14, Windows-tagged packages/cross-build and Linux
  arm64 build.
- **Migration 057 and upgrade from 0.5.3:** published 056 is unmodified.
  `tests/schema-smoke.sh` checks schema 59/privileges/repeat/future refusal;
  `tests/agent_pc_upgrade.sh` applies 056–058 to a populated schema-055 DB;
  `tests/agent_pc_review_upgrade.sh` builds a populated schema-056 DB with an
  erroneous same-model monitor link, applies 057, verifies existing cards,
  serials and active links are untouched, exactly the conflicting link gets an
  open `accounting` discrepancy (`reason=peripheral_link_review`,
  `issue=strong_identifier_conflict`, observed/target serials), the detail API
  exposes it, candidate search returns the exact-serial monitor only and
  serial-less shared-printer name reuse still works. CI/release workflows run
  `MIRV_UPGRADE_FROM=v0.5.3 ./tests/org-upgrade-smoke.sh`.
- **API regressions (`tests/agent-pc-adoption-smoke.py`):** two PCs with LG
  24EA53 serials `REVIEW-DISTINCT-1`/`REVIEW-DISTINCT-2` create two standalone
  cards; repeat snapshot delivery creates no duplicate; same serial reuse and
  same-key replay are idempotent; explicit conflicting monitor selection, wrong
  type (printer), foreign-organization target (404/no leak) and viewer ACL are
  rejected atomically without host/card/link writes; retry with the same key
  succeeds; existing shared monitor/printer reuse tests remain green.
- **UI/Playwright:** RU/EN discrepancy view explains
  `peripheral_link_review` without hiding details; `web/agent-pc-smoke.mjs`
  extends the real-agent full scenario with two 24EA53 serials creating
  separate cards, a third PC with the first serial reusing its exact card and
  no duplicate; Chromium/Firefox runs via `tests/agent-pc-e2e.sh`.
- **Automated regression:** root/agent Go tests/vet/race, Windows-tagged
  compilation/cross-build, Linux arm64 build, frontend check/build/audit,
  schema/restore/upgrade smoke, full `tests/compose-smoke.sh`, and exact-SHA
  CI before merge/release. Windows/arm64 runtime and unprivileged DMI
  limitations remain declared below.

## TMS #381 — 0.5.6 Linux memory verification

- Collector/SMBIOS Type 17 parser/helper/client tests cover double-NUL string
  termination, empty slots, KiB/MB/extended/unknown sizes, missing vendor or
  serial values and module identity within PC+slot; the helper uses fixed
  paths, root-only execution, atomic protected result writes and per-collection
  nonces.
- `tests/agent-smbios-linux.sh` runs the real unprivileged Linux agent in an
  isolated container against a synthetic DMI fixture and the root helper,
  verifying module facts, freshness after failure, permissions and
  install/uninstall cleanup; Windows-tagged compilation/builds and collector
  fixtures remain regressions.
- `tests/agent_memory_upgrade.sh` upgrades schema 58 with stored gzip snapshots
  lacking memory facts, verifies non-destructive idempotent backfill, links,
  slot identity and unchanged-snapshot recovery without duplicate history.
- `tests/agent-memory-smoke.py` verifies API facts/modules, missing-DMI
  carry-forward without false missing discrepancies and auth checks; Playwright
  covers memory-only PC cards with installed vs OS MemTotal, unknown totals
  never shown as zero and RU/EN/light/dark/narrow layouts.

## TMS #380 independent-review rework — 0.5.5 verification

- **Linux/Windows collectors:** `TestLinuxGPUCollectorFinalPCIBDFBehindBridge`
  verifies two endpoint GPUs behind one shared bridge path without
  `PCI_SLOT_NAME`, repeated endpoint deduplication by final BDF, and
  `pciAddressFromPath` selecting the last path component. Windows unique-serial
  matching and cross-build checks remain unchanged and run on Go 1.26.12 and
  legacy Go 1.20.14.
- **Peripheral identity (migration 058):** `peripheral_strong_match` limits
  automatic strong matching to serial/inventory identifiers (EDID hash no
  longer auto-merges); `peripheral_asset_has_strong` includes the card's own
  normalized `inventory_number`; preview marks weak model/name suggestions as
  `ambiguous`; adopt rejects unselected ambiguity, accepts explicit validated
  `asset_id`, supports explicit `create_new:true` without bypassing a strong
  candidate, and keeps shared-printer explicit reuse atomic and idempotent.
  Legacy weak-name/EDID/inventory links are flagged as open
  `peripheral_link_review` discrepancies without changing cards/links.
- **Upgrade:** new `tests/agent_pc_review_058_upgrade.sh` upgrades a populated
  schema-057 (0.5.4) database and verifies preservation, expected
  `weak_identity_unverified`/`strong_identifier_unverified` discrepancies,
  strong-helper/candidate/preview/privilege behavior and repeat migration;
  `tests/agent_pc_review_upgrade.sh` and `tests/agent_pc_upgrade.sh` cover
  schema-056/055 through 058. CI/release run `MIRV_UPGRADE_FROM=v0.5.4`.
- **API and UI/Playwright:** `tests/agent-pc-adoption-smoke.py` adds two
  identical serial-less monitors (same EDID and no strong ID), explicit
  `create_new`, strong-conflict bypass refusal, inventory-number-only card and
  explicit shared-printer reuse/concurrency. `web/agent-pc-smoke.mjs` adds
  explicit printer selection and serial-less monitor create/choice flows in
  Chromium and Firefox.
- **Self-review/CI:** exact-SHA CI, main push CI, full local
  `MIRV_FIREFOX_SMOKE=1 ./tests/compose-smoke.sh`, Go test/vet/race on both
  toolchains, Windows-tagged compilation/cross-build and Linux arm64 build.

Post-0.5.0 work on `main` (TMS #316–#318, #226, #351) added Inventory/Stock/
Runbooks MCP parity, Runbook attachment deletion UI and an explicit validated
`min_version` in release builds (`0.5.0` for `v0.5.1`, so installed `0.5.0`
agents can self-update), with a permanent upgrade regression from published
`v0.5.0` (schema 51) to schema 53. `v0.5.1` was published on 29.12.2026; TMS
#352 on `main` prepares `v0.5.2` (schema 55) with keyless pending approval,
configured package downloads, the observation identifier fix and enriched
agent inventory result/history APIs. No new services are introduced.

## Requirement checklist and verdict (revised TMS #300)

| Requirement | Verdict | Evidence |
|---|---|---|
| Remove mandatory publisher signing/keys from installation and update; no PKI, developer/instance keys, rotation or signing secrets | Pass | Removed `agent/cmd/mirv-agentsign`, keyring/Ed25519 verification and signing-key build flags, installer trusted-key blocks/Ed25519 crypto, `key_id`/`signature` manifest/update fields and secret-based release steps. Static checks in `tests/agent-release-smoke.sh` assert their absence. |
| Keep useful work: manual release workflow builds all 11 supported artifacts, embeds catalog with versions/sizes/SHA-256 and installers in MIRV image, verifies exact published image, publishes release | Pass | `agent/packaging/release/build-release.sh` + `.github/workflows/preview-release.yml`: 11 artifacts (4 binaries, DEB/RPM amd64/arm64, EXE, modern/legacy MSI), unsigned manifest, staged image context, exact-image manifest/artifact/script verification, digest/image-id/label check before GitHub release/promotion; no release, tag or image was published by this task. |
| Admin downloads suitable installer from own server and installs manually | Pass | `install.sh`/`install.ps1` select platform artifact from server catalog, verify size/SHA-256, write protected bootstrap and call native installer; `tests/agent-release-smoke.sh` installs the built release artifact from a fake configured server; `tests/agent-installer-smoke.sh` covers binary/DEB/RPM install. |
| Installed agent updates only from configured server via existing management mechanism; TLS/source/size/SHA-256/platform/version verified; safe replacement/rollback/config/id/credentials preserved | Pass | Unsigned `UpdateManifest`, manager/downloader/apply/rollback tests; Linux updater readiness fix for unprivileged agent status check; `tests/agent-installer-smoke.sh` update e2e 0.5.0→0.5.1 from configured server (hash, restart, `update-state.json` succeeded, `.previous` 0.5.0, config/credential/agent_id preserved, first snapshot). |
| No new complex architecture or command modes | Pass | Reused existing build/packaging scripts, embedded catalog, request/update state machine and watcher; removed code rather than adding infrastructure; migration 051 only simplifies artifact metadata. |
| Update ADR and documentation | Pass | Updated `docs/adr/0021-mirv-agent.md`, `docs/agent.md`, `docs/agent-operations.md` (incl. compatibility/limitations), `agent/README.md`, `docs/architecture.md`, `docs/deployment.md`, `docs/mcp.md`, `README.md`, UI text `web/src/AgentKeys.tsx`. |
| Compatibility with existing agents and explicit limitations documented/tested | Pass | Existing config/agent_id/credentials preserved by installer/update e2e and schema migration 051; limitations for earlier signed-build agents, old bootstrap signing fields and old update payloads documented in `docs/agent-operations.md`; migration 051 preserves agent/credential/snapshot/Inventory data and re-syncs unsigned catalog. |
| Test full build/serve/install/update path without keys and negative scenarios; self-review and CI exact SHA | Pass locally; CI tracked in TMS #300 | Local: `go test ./...` (agent), `go test ./cmd/mirv`, `tests/agent-unsigned-upgrade-smoke.sh`, `tests/agent-release-smoke.sh`, `tests/agent-installer-smoke.sh`, `tests/compose-smoke.sh`, `tests/org-upgrade-smoke.sh` (v0.4.0-rc.2 and v0.5.0). Negative malformed manifest/checksum, mismatched exact-image manifest, update/hash/platform/version/rollback unit and installer e2e coverage. CI job `agent-release` plus full matrix runs on PR #10. |

## Verification matrix and evidence

### 1. Agent module unit/integration (`go test ./...`)

Run with pinned Go toolchains (Go 1.26.12 modern/Linux and Go 1.20.14 legacy
cross-compile, matching CI):
- `go mod verify`, `go test ./...`, `go vet ./...`, `go test -race ./...`;
  all Windows-tagged test packages compile with both toolchains; modern
  `govulncheck` clean.
- Coverage includes strict config/`0600`/Windows ACL compilation, atomic
  write failure injection and `CommittedError` visibility, transport
  TLS/redirect/timeout/backoff/limits/401/403, enrollment validation and
  atomic config write, single-snapshot store + legacy FIFO migration +
  delivery/receipt/limits, offline collect/import, bounded collectors with
  process/Job Object isolation and timeouts, schedule/CRON/DST/rare dates/
  jitter, health/diagnostics redaction, request coalescing/results/replay,
  and unsigned update state machine (`pending→accepted→downloading→
  installing→awaiting_restart→succeeded|failed|rolled_back`), bounded
  download/SHA-256/size, platform/artifact/version/min-version checks, atomic
  replacement, `.previous` backup/recovery, service restart/fresh health
  confirmation, rollback/rollback-failed paths, already-installed/mismatch
  behavior and restart reconciliation.
- Removed tests/mechanisms for Ed25519 keyrings, key rotation/floor and
  signature verification; negative update tests now cover tampered/missing/
  oversized/short artifact, hash/size mismatch, platform/version errors,
  unsafe staged file, replaced/corrupted install, restart/health failure and
  rollback. Protocol tests assert legacy update payload fields `key_id`/
  `signature` are no longer accepted.

### 2. PostgreSQL / schema / API E2E

- Schema `mirv_agent` migrations 035–051: migration 051
  `agent_unsigned_artifacts` removes publisher signing columns/functions
  (`artifact_releases.key_id/signature`, `artifact_release_json`,
  `artifact_sync`, `request_payload_valid`, `artifact_for_update`), clears
  derived catalog rows for re-sync of the unsigned embedded catalog and keeps
  agent records, credentials, snapshots, requests, audit and Inventory data.
- `tests/agent-unsigned-upgrade-smoke.sh` (CI `agent-release`): applies
  migrations through schema 50, inserts legacy agent/credential/snapshot and
  signed catalog metadata, applies migration 051 and verifies agent data is
  preserved, derived catalog rows are cleared, signing columns are absent,
  unsigned catalog sync/update payload works and legacy `key_id`/`signature`
  update payload fields are rejected.
- `tests/schema-smoke.sh`, `tests/agent-smoke.py`,
  `tests/agent-matching-smoke.py`, `tests/restore-smoke.sh` and
  `tests/org-upgrade-smoke.sh`/`tests/inventory_identity_upgrade.sh` cover
  artifact sync/manifest validation without signatures, update request
  validation/coalescing/authorization, ACL/cross-tenant negatives, snapshot
  history/retention, restore of nonempty agent data, upgrades from published
  releases (e.g. `v0.4.0-rc.2` schema 34, `v0.5.0` schema 51 and `v0.5.1` schema 53 to current schema 55 and `v0.5.0`
  schema 51 to 53 with populated Inventory/stock/Runbooks attachments/agent
  data, repeated migration, restart and MCP reads in CI and release workflow)
  and browser UX (`web/agents-smoke.mjs`, Chromium/Firefox in CI; `web/agent-pc-smoke.mjs` for TMS #380).

### 3. Installers, release catalog and unsigned update E2E

- `tests/agent-installer-smoke.sh` (CI `agent-installers`): builds unsigned
  Linux amd64/arm64 and Windows modern/legacy binaries and all packages
  (DEB/RPM, EXE, modern/legacy MSI); verifies static constraints/no inbound
  listener/no MirvMon dependency; negative malformed manifest (rejected
  before artifact download) and checksum mismatch (rejected before execution/
  enrollment); isolated Linux binary/DEB/RPM install, upgrade, uninstall with
  credential preserve/revoke, preseed bootstrap `0600`, service
  account/health/first snapshot, MirvMon stub coexistence; PowerShell script
  parse and EXE selector check when `pwsh` is available; unsigned self-update
  e2e from configured server (artifact download/hash, service restart,
  `update-state.json` succeeded, `.previous` 0.5.0, config/credential/agent_id
  preserved) plus negative update e2e with mismatched artifact digest
  (`failed/checksum_mismatch`, installed 0.5.0 kept, no `.previous`) and an
  incompatible `min_version=0.5.1` manifest (`failed/min_version_not_met`, no
  artifact download, installed 0.5.0 kept, no `.previous`).
- `tests/agent-release-smoke.sh` (new CI `agent-release`): static workflow
  guardrails (manual `workflow_dispatch` only, no signing secret/key/
  `mirv-agentsign`, explicit `min_version` input and `--min-version` flag),
  rejects missing/malformed/newer `min_version` values before building,
  builds all 11 `v0.5.2` artifacts with `min_version=0.5.0` and unsigned
  catalog without keys, checks exact manifest fields/version metadata (no
  `key_id`/`signature`), builds the
  server image from the staged catalog, verifies the exact image serves the
  exact manifest, all artifacts, and unsigned
  scripts; rejects a mismatched manifest for the same image; installs the
  exact built release artifact from a fake configured server and verifies
  enrollment/first snapshot/config ownership/version; `tests/agent-install-packages-smoke.sh`
  verifies configured keyless/auto package downloads and real Linux DEB/RPM
  installs. No release or production secret is touched. Negative unit/e2e
  coverage for incompatible `min_version`, downgrade refusal and rollback is
  retained.

### 4. Compatibility and principal limitations

- Existing registered agents, credentials, config, schedules and snapshot
  history are preserved; new installer/update preserves `config.json`,
  `agent_id` and credentials (tested in update e2e including `0.5.0 -> 0.5.1`).
  Normal inventory/config/diagnostics APIs are unchanged. `v0.5.2` release
  manifests declare `min_version=0.5.0`; agents below the declared minimum are
  still rejected with `min_version_not_met`, and downgrade/rollback negatives
  remain covered by manager/apply tests.
- Earlier signed-build agents still require Ed25519 signatures from removed
  embedded keys; they cannot consume the unsigned catalog for self-update or
  new installer verification. They must be manually upgraded/reinstalled with
  the new package/binary; their server-side identity/credentials remain valid.
- Old one-time bootstrap files containing removed `artifact`, `version`,
  `min_version`, `key_id`, `signature`, `sha256` or `size` fields are rejected
  by the strict new parser; regenerate them with the current installer or
  `mirv-agent install --url --key`.
- Old update requests carrying `key_id`/`signature` payload fields are not
  valid new update requests and must be recreated; migration 051 clears
  derived catalog rows to re-sync the unsigned embedded catalog. Publisher
  keys are no longer used; trust in updates equals trust in the configured
  MIRV server over TLS, and server compromise is an accepted owner risk.

## Declared, not confirmed / post-release owner checks

Per TMS #225 these unavailable real-target-OS checks are not a release blocker
but remain post-release owner practical tests:

1. **Modern Windows x64 runtime** (Windows 10/11, Server 2016/2019/2022/2025):
   silent EXE/MSI install, enrollment, service `MirvAgent`, collector output,
   update and rollback, ACL/event/health behavior. The service currently runs
   as SCM LocalSystem under the accepted update-helper design; an
   unprivileged split requires a separate approved design.
2. **Legacy Windows x64 runtime** (Windows 7 SP1, 8, 8.1, Server 2008 R2 SP1,
   2012, 2012 R2): pinned Go 1.20.14 build/cross-compile/tests pass; real
   runtime install/service/update/rollback not executed (legacy Go 1.20.14 EOL
   residual risk documented as donor-baseline parity).
3. **Linux arm64 runtime**: cross-build and DEB/RPM build verified; real
   install/service/update not executed.
4. **Real MirvMon Agent joint operation**: automated Linux container
   coexistence uses a path/service/config/process stub and static disjointness
   checks; install both real products on a target host as a post-release test.
5. **PowerShell** if `pwsh` is unavailable: syntax/selector check is skipped
   locally when missing and runs in CI when available.
6. **Release publication**: `v0.5.1`–`v0.5.5` were published on 29–30.12.2026;
   owner must approve publication of the prepared `v0.5.6`; the manual
   release workflow builds/verifies the unsigned catalog/image and requires no
   signing keys or secrets. Repository default catalog remains empty and
   fail-closed; branch pushes never publish. The release workflow requires the
   explicit `min_version` input for `publish`.
7. **Real external network/TLS/proxy conditions**: unit tests cover TLS
   enforcement/redirects/timeouts/proxy/user-agent and local Compose covers DB
   outage recovery; real customer reverse-proxy/PKI/proxy path remains a
   deployment check.

## Reproduce the local checks

```sh
# Agent module (pinned CI images; use separate cache dirs/containers as in CI)
# inside agent/: go mod verify; go test ./...; go vet ./...; go test -race ./...
node --check prototype/app.js
node --check prototype/agent/agent.js
node tests/mirv-agent-schema-smoke.mjs
node tests/agent-prototype-smoke.mjs
./tests/agent-installer-smoke.sh   # unsigned install/update/rollback/coexistence e2e
./tests/agent-smbios-linux.sh      # real unprivileged Linux agent + root SMBIOS helper, freshness/fallback
./tests/agent-upgrade-056.sh       # real 0.5.2 -> 0.5.5 -> 0.5.6 self-update chain
./tests/agent-unsigned-upgrade-smoke.sh # migration 051 compatibility/unsigned catalog
./tests/agent-release-smoke.sh     # 11-artifact v0.5.2/min_version=0.5.0 build, exact image serve/install, configured package e2e, negatives
./tests/compose-smoke.sh           # schema/agent/matching/PC adoption/restore/upgrade/browser smoke
MIRV_UPGRADE_FROM=v0.5.0 ./tests/org-upgrade-smoke.sh # filled v0.5.0 schema 51->55 regression
MIRV_UPGRADE_FROM=v0.5.1 ./tests/org-upgrade-smoke.sh # filled v0.5.1 schema 53->55 regression
```

For TMS #381 the targeted scripts are `tests/agent-smbios-linux.sh`,
`tests/agent_memory_upgrade.sh`, `tests/agent-memory-smoke.py`,
`tests/agent-upgrade-056.sh` and the memory-only Playwright check in
`web/agent-pc-smoke.mjs`.

For TMS #380 the targeted scripts are `tests/agent_pc_upgrade.sh`,
`tests/agent_pc_review_058_upgrade.sh`, `tests/agent-pc-adoption-smoke.py`,
`tests/agent-pc-e2e.sh` and `web/agent-pc-smoke.mjs` in addition to the
regression commands above.

CI on PR #10 (branch `agent-0.5-control`) runs:
`prototype`, `foundation` (frontend build/audit, root Go test/vet/race/vuln,
Vault DB integration, Compose smoke incl. upgrades/restore/Firefox browser),
agent tests (Go 1.26.12 and 1.20.14 with cross-test compilation and modern
vulnerability scan), reproducible builds for all four artifacts, installer
packaging/unsigned update/Linux container e2e, and release build/exact image
serving/install smoke (`agent-release`). CI result for the final commit is
tracked in TMS #300/PR #10; task #225 remains a stage record. Current `main`
and v0.5.5 PR CI additionally run the `v0.5.0`/`v0.5.1`/`v0.5.3`/`v0.5.4` upgrade regressions,
the explicit `min_version=0.5.0` release manifest checks and configured
keyless/auto package e2e; no release is published until all required checks
are green, independent review is complete and the owner approves publication
separately.
