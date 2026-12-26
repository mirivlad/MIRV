# MIRV Agent — stage 10 verification report and release-readiness matrix

Task: TMS #225, «MIRV Agent, этап 10 — верификация, документация и готовность
к релизу» (parent #213, technical project #215). Project 10.
Baseline implementation commit verified for this report: `c0a1d80`
(`agent-0.5-control`); the stage 10 commit adds this report, operator manual,
examples, documentation/CI/test updates only. Exact final commit SHA and CI run
result are recorded in TMS #225 and PR #10 checks.

Status: automated verification and documentation are complete for the 0.5.0
release decision. No 0.5.0 tag, production signing key, signed production
artifact, image or GitHub release has been published. Release publication is
an explicit owner gate; branch pushes do not publish releases
(`.github/workflows/preview-release.yml` is manual `workflow_dispatch`). Task
#213 remains open by definition.

## Requirement checklist and verdict

| #225 requirement / owner decision | Verdict | Evidence |
|---|---|---|
| Test matrix unit/DB/Compose/Linux/Windows (amd64, arm64, legacy)/DEB/RPM/script/MSI/EXE/coexistence/offline/retry/dedup/update+rollback/schedules+CRON/ACL/restore/upgrade | Covered in automated suites below; real target-OS runtime unavailable on tomas is declared/unconfirmed, not a blocker for 0.5.0 | Matrix sections below; CI jobs `prototype`, `foundation`, `agent`, `agent-build`, `agent-installers`; local runs of agent tests, installer smoke and Compose smoke passed on 2026-12-27. |
| Instance and organization registration keys verified | Pass | `tests/agent-smoke.py`: org key with directory binding/max uses, instance-key instance-admin-only creation, explicit org requirement, cross-org/binding mismatch, expiry, revocation, max-use exhaustion, metadata-only list/detail, one-time secret, replay without secret. |
| Retention 365 days configurable | Verified under superseding owner decision 25.12 | Policy API/DB default `retention_days=365`, accepted range `1..3650`, update/optimistic version/audit tested; per owner decision 25.12 snapshot history keeps changed states permanently for agent lifetime with **no time-based deletion**. `tests/agent-smoke.py`/`compose-smoke.sh` age snapshots and compact receipts 500 days and assert `retention_cleanup` deletes 0 snapshots while keeping policy value; docs/UI expose no retention deletion control. This supersedes the original 19.12 wording and is consistent with ADR 0021 and `docs/agent.md` §1. |
| MCP ACL and audit verified | Pass | `tests/agent-smoke.py`: read-only vs write token tool surfaces, explicit `org_id`, cross-org denial, read-only write denial, agent Bearer rejected on `/mcp`, registration-key metadata only (no secret/digest), policy/schedule/group/request/cancel flows, no secret creation/rotation tools. `tests/compose-smoke.sh`: ≥10 distinct `mcp.agent.*` audit actions, all agent admin/MCP mutations and agent events audited, secret scan of audit/events/requests/tables finds no `mirvk_`/`mirva_` and digest-only storage. |
| Remote activation through MirvMon and any MirvMon integration excluded; MirvMon not modified | Pass | Static checks in `tests/agent-installer-smoke.sh`: no inbound listener (`net.Listen*`), no MirvMon module dependency/import in agent code/go.mod/go.sum, no MirvMon agent/management API namespace references in agent/server agent code. Agent module has no runtime dependency on MirvMon; behavior tests exercise only `/api/v1/mirv-agent/*` and `/api/v1/agents/*`. MirvMon source/repo was not changed. `agent/NOTICE` records donor baseline and exclusion. |
| Coexistence with MirvMon Agent verified by automated tests in available environments | Pass for available environment; real MirvMon binary joint runtime is post-release owner check | `tests/agent-installer-smoke.sh` binary container installs real MIRV Agent binary/installer beside a MirvMon stub occupying `/opt/mirvmon-agent`, `/etc/mirvmon-agent/config.json` (0600), `/var/lib/mirvmon-agent` and a running process; install/upgrade/uninstall/revoke preserve MirvMon files/process and credentials do not overlap; paths/services/packages/users are unit-tested disjoint (`internal/paths`). Real MirvMon agent binary coexistence on a real host is in the post-release checklist. |
| Automatic checks, cross-compilation of all target architectures, dependency and Windows API checks, legacy compatibility no worse than MirvMon | Pass | Go 1.26.12 and Go 1.20.14: `go mod verify`, unit/vet/race, all packages' Windows-tagged tests cross-compiled with `GOOS=windows GOARCH=amd64 GOAMD64=v1`; modern/Linux builds with Go 1.26.12, legacy Windows with Go 1.20.14 (same pinned toolchain as audited donor baseline); reproducible builds for linux-amd64/linux-arm64/windows-amd64/windows-legacy-amd64 in CI. `govulncheck` on Go 1.26.12 agent module: no vulnerabilities found. Windows APIs used are legacy-safe kernel32/advapi32/registry/SCM/Job Object APIs present since Windows 7 (see below); all Windows-tagged test packages compile under both toolchains. Legacy Go 1.20.14 is EOL upstream (residual risk documented below); compatibility stays no worse than donor baseline. |
| Tests of available environments and installer artifacts | Pass | Installer smoke builds test-signed Linux amd64/arm64 and Windows modern/legacy binaries, DEB/RPM for both architectures, NSIS EXE and modern/legacy MSI; verifies MSI secure/hidden properties, deferred actions, failure propagation and ordering; Linux binary/DEB/RPM install/upgrade/uninstall/preseed/service/health/first snapshot/preserve-vs-revoke; tampered-manifest negative before download/execute. Compose smoke runs migrations/DB/API/matching/restore/upgrade/browser E2E. |
| Architecture/ADR, installation/operations/restore docs, examples updated; no contradictions with approved owner decisions | Pass | Updated `docs/architecture.md`, `docs/adr/0021-mirv-agent.md`, `docs/adr/README.md`, `docs/agent.md`, `docs/deployment.md`, `docs/roadmap.md`, `README.md`, `agent/README.md`; added `docs/agent-operations.md` and validated examples in `agent/examples/`; retention/owner-decision 25.12, remote-activation exclusion, declared-vs-confirmed OS status, schema 50 branch (agent 035–048 + Inventory identity 049–050), and owner-gated release are consistent. |
| Final report ready; release/images only after explicit owner approval | Pass | This report + TMS #225 report. No release, image publication, production signing key or tag created; preview-release workflow remains manual. |
| Unavailable real target OSes are not a release blocker and are recorded | Pass | Available checks pass; real Windows modern/legacy and arm64 Linux runtime, real MirvMon binary coexistence, and production signing/publishing are listed as declared/unconfirmed/post-release owner checks below. No VM/test stand was deployed on tomas. |
| TMS #213 not closed within #225 | Pass | #213 left open; #225 is the final stage task. |

## Verification matrix and evidence

### 1. Agent module unit / integration (`go test ./...`)

Run locally with the pinned CI images on 2026-12-27:

- `golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0`
- `golang:1.20.14-bookworm@sha256:9fa9101141c01e9440216d32eb2b380b3c3079bea07aeab3546020cc91b3662c`

Results: `go mod verify` all modules verified; all 21 packages pass;
`go vet ./...` clean; `go test -race ./...` all pass; Windows cross-compilation
of every package's test binary passes with both toolchains; modern/Linux builds
(linux-arm64, windows-amd64) and legacy Windows build pass. Examples tests
(`agent/examples/examples_test.go`) validate all four example files.

Coverage includes: strict config/Legacy `queue_limit` acceptance/`0600` ACL and
Windows ACL compile tests; atomic write failure injection (pre/post-commit
`CommittedError`, real file changes); transport TLS/redirect/timeouts/backoff/
response limits/401/403; enrollment success/failure; single current snapshot
store with legacy FIFO migration, disk failure injection, pending delivery
not blocking due collection, multi-day offline/restart delivering only latest
snapshot, persisted delivery/dedup across restart/crash with same `sample_id`,
mandatory `once --require-delivery`, negotiated limits, persisted last
collection/warnings; collectors on Linux/Windows fixtures with golden output,
placeholder filtering, redaction, isolated worker process/Job Object/process
group containment, timeouts/leaks/bounds; offline `collect`; schedules
interval/time/CRON/timezone/DST gap+overlap/DOM-DOW-OR/rare dates 2096–2104/
shared jitter; request coalescing/cancel/replay/fresh inventory; health/
diagnostics redaction; update state machine, signed manifest Ed25519/key
rotation/floor, download bounds/SHA-256, atomic replace/.previous, service
restart/health confirmation, rollback and failure/rollback_failed paths,
awaiting_restart crash/restart reconciliation, already-installed and
version-mismatch behavior; runner request/delivery/auth flows and CLI exit
codes.

### 2. Dependencies, vulnerabilities and Windows API compatibility

- `agent/go.mod` is a separate module with only `github.com/gwatts/rootcerts`
  and `golang.org/x/sys`; `go mod verify` passes; no MirvMon dependency.
- `govulncheck@v1.11.0` against Go 1.26.12 agent module: **No vulnerabilities
  found** (the previous Go 1.26.6 image flagged standard-library advisories
  fixed in 1.26.9–1.26.12; CI/images now use Go 1.26.12, matching root
  `go.mod` Go 1.26.12).
- Go 1.20.14 remains pinned only for the mandatory legacy Windows build, the
  same last supporting release line used by MirvMon v0.10.2. It is EOL
  upstream; no legacy stdlib security update exists without dropping Windows
  7/8/Server 2008 R2/2012 support. Residual risk is documented and accepted as
  donor-baseline parity; real legacy runtime tests are post-release owner tests.
- Windows API use checked: `MoveFileExW`/UTF-16 path helpers, protected DACL
  via `SecurityDescriptorFromString`/`SetNamedSecurityInfo` and ACL query
  helpers, Job Objects (`CreateJobObject`, `SetInformationJobObject`,
  `AssignProcessToJobObject`, `TerminateJobObject`, `QueryInformationJobObject`),
  `OpenProcess`/`CloseHandle`, registry enumeration (`x/sys/windows/registry`),
  service manager/SCM (`x/sys/windows/svc`, `svc/mgr`), `OpenProcessToken`, and
  `syscall.EscapeArg`. No Windows 10-only API is used; these are available on
  the declared Windows 7+ x64 baseline. CI now compiles **all** Windows-tagged
  test packages (not just config/atomicfile) for both toolchains.

### 3. PostgreSQL / schema / API E2E

`tests/compose-smoke.sh` (local exit 0, 84 printed `PASS` lines; includes
`tests/schema-smoke.sh`, `tests/agent-smoke.py`,
`tests/agent-matching-smoke.py`, `web/agents-smoke.mjs`,
`tests/restore-smoke.sh`, upgrade scripts) and
`tests/agent-requests-upgrade-smoke.sh` cover:

- Schema `mirv_agent` migrations 035–048 on current schema 50 branch:
  fail-closed forced RLS, no direct runtime table/sequence grants,
  SECURITY DEFINER fixed `search_path`, digest-only columns, default global
  03:00 UTC + 300s jitter schedule, cron/timezone validation and Sunday union,
  priority/disabled override, scheduler no-storm/coalescing/unique keys,
  snapshot permanent changed-state history and compact receipts, request
  lifecycle, purge/archive semantics, checksum/replay checks.
- Instance/org registration keys, enrollment bindings/limits/expiry/revoke,
  individual credential rotation overlap/revoke, archive/restore, org archive
  blocks API/enroll, membership removal ACL, cross-tenant/wrong agent/cookie/
  CSRF/Bearer negative checks, secret digest/absence scans and audit actions.
- Request lifecycle/coalescing/cancel/bulk/cancel-bulk/detail, snapshots
  accepted/changed/unchanged/duplicate same `sample_id`, conflict, gzip,
  redaction, ACL, admin raw snapshot access; diagnostics validation/redaction;
  offline import preview/commit/idempotent/duplicate/conflict/schema/auto-create.
- Policy default `retention_days=365`, updates to 30/45, version conflict and
  invalid range rejection; 500-day age retention test confirms snapshots and
  compact receipts are not deleted (`snapshots_deleted=0`).
- MCP tools read/write, scopes, ACL, idempotency, audit and no secret values.
- Artifact manifest/scripts no embedded key secret, allowlist/path traversal
  negative, admin sync permission.
- Matching/Inventory (`tests/agent-matching-smoke.py`, 29 PASS groups):
  strong/weak/placeholder identifiers, source/reinstall dedup, ambiguity/
  conflict manual resolution, auto-create off-by-default and race-safe,
  hardware disappearance discrepancy without Inventory changes, stock
  suggestion confirmation/rejection/stale checks/reason, lifecycle replay,
  primary inventory host/components, multiplicity/serial-less groups,
  composition reconciliation proposals, manual ignore/unlink, org-wide
  conflicts, transfer/purge ACL isolation and no automatic accounting/stock/
  disposal changes.
- Upgrades: `tests/org-upgrade-smoke.sh` verifies actual image upgrades from
  published releases including `v0.4.0-rc.2` (schema 34) to current schema 50
  and tested rollback restoring pre-upgrade dump on schema 34; migration 042
  command-queue-to-requests upgrade preserves rows/events/coalescing and
  removes old tables/functions.
- Restore: `tests/restore-smoke.sh` inserts non-empty agent key/agent/
  credential/snapshot/audit/request/policy rows plus Runbooks/Directory/
  Inventory/attachments, dumps with `pg_dump`, restores into independent
  database and verifies counts/content/ACL/RLS; `mirv_runtime` remains
  without direct `mirv_agent` table access.
- Browser UX: `web/agents-smoke.mjs` in Compose smoke verifies desktop/mobile,
  light/dark, RU/EN, keyboard/Escape/native dialogs, focus, empty/loading/
  error/retry states, one heading/one back control, local organization filters
  defaulting to all accessible/no global selector, keys/install/commands/
  schedules/CRON/discovered/import/match/stock/roles/no retention setting;
  CI foundation runs Chromium and Firefox (`MIRV_FIREFOX_SMOKE=1`), local run
  Chromium passed.
- Production JS/checks: prototype prototype smoke (`agent-prototype-smoke.mjs`)
  and JSON Schema/golden fixtures (`mirv-agent-schema-smoke.mjs`) pass locally.

### 4. Agent device/host unit and lifecycle behaviors (offline/retry/dedup/update)

Detailed in section 1. Specific required scenarios and tests:

| Scenario | Automated evidence |
|---|---|
| Offline queue/single snapshot/legacy migration/corruption | `internal/snapshot`, `internal/runner` tests (fault injection, FIFO migration, pending not blocking due collection, multi-day recovery, limits). |
| Retry/idempotency/dedup without duplicates | runner tests for redelivery same `sample_id`, confirmed delivery across restart/crash, duplicate receipt without recollection, `once` delivery requirement; DB snapshot duplicate/conflict/compact receipt tests. |
| Update + rollback | `internal/update` verify/download/apply/rollback tests (bad signature/hash/size/version/old, key rotation/revocation/floor, atomic replace/.previous, service health/restart, rollback/failed states, already-installed, mismatch); `internal/runner` awaiting_restart crash/restart; installer smoke signed manifest tampered negative and Windows PowerShell verifier when `pwsh` available. |
| Schedules + CRON | `internal/schedule` unit tests (DOM/DOW OR, Sunday 0/7, 2096–2104 rare dates, DST gap/overlap, shared MD5 jitter) and SQL `schema-smoke.sh` cron/timezone/priority/disabled/scheduler tick tests + `comments`/`agent-smoke.py` API/effective schedule tests. |
| ACL/tenant isolation | API/DB negative tests listed above; MCP ACL/audit; agent Bearer prefix isolation; cross-tenant/purge/matching ACL. |
| Restore/upgrade | `tests/restore-smoke.sh` non-empty agent data; `tests/org-upgrade-smoke.sh` from v0.4.0-rc.2 and other releases with rollback; `tests/agent-requests-upgrade-smoke.sh`. |
| Default policy / retention | `retention_days` default 365, configurable 1..3650, no deletion per owner decision 25.12; tested and documented. |
| No remote activation/MirvMon unchanged | Static grep/no-listener/no-MirvMon-dependency/no-MirvMon-API checks in installer smoke; unit path disjointness; stub coexistence test; donor notice. |

### 5. Installers and packaging (`tests/agent-installer-smoke.sh`)

Local run passed on 2026-12-27 (exit 0):

- Static shell syntax and templates check (no duplicate service templates in install.sh), atomic replacement in Windows installer, MSI failure propagation/no `Return="ignore"`, NSIS uninstall error propagation, no inbound listener, no MirvMon dependency/import/API namespace.
- Builds Linux amd64/arm64 and Windows modern/legacy test-signed binaries with Go 1.26.12 / Go 1.20.14 pins.
- Builds DEB/RPM for amd64/arm64 (0.5.0 and upgrade 0.5.1), NSIS EXE and modern/legacy MSI packages; inspects MSI properties (`SecureCustomProperties`, hidden `KEY`/`CustomActionData`), custom actions/sequence/order and failure modes.
- Tampered manifest rejected before artifact download/enroll (negative test), then binary installer E2E in isolated container: enroll, first snapshot, config `0600`/service user, service/health, upgrade without re-enroll, uninstall preserve/revoke, MirvMon stub paths/process/config untouched.
- DEB and RPM isolated container E2E: install/upgrade/uninstall preserve, purge/revoke remove local data, service user/first snapshot.
- Local environment had no `pwsh`, so PowerShell Ed25519 verifier step printed `SKIP: pwsh not installed`; CI `agent-installers` runs on `ubuntu-latest` and executes it when `pwsh` is available. Real Windows MSI/EXE/legacy runtime install/service/update/rollback is not executable on tomas and is declared/unconfirmed below.

## Declared, not confirmed / post-release owner checks

Per TMS #225, unavailable real target environments are not a blocker for the
0.5.0 release decision. They must be recorded and verified by the owner after
release, starting with a non-critical host/server:

1. **Modern Windows x64 runtime** (Windows 10/11, Server 2016/2019/2022/2025):
   silent EXE/MSI install, enrollment, service `MirvAgent`, collector output,
   update and automatic rollback, ACL verification, event/health behavior. The
   service currently runs as SCM LocalSystem under the accepted update-helper
   design; an unprivileged split remains a separate approved design item.
2. **Legacy Windows x64 runtime** (Windows 7 SP1, 8, 8.1, Server 2008 R2 SP1,
   2012, 2012 R2): build/compile/tests pass with Go 1.20.14 pinned toolchain;
   actual install/service/collection/update/rollback not executed. Legacy
   Go 1.20.14 EOL residual vulnerability risk remains as donor-baseline parity.
3. **Linux arm64 runtime**: cross-build and DEB/RPM build verified; install/
   service/update on real arm64 host not executed.
4. **Real MirvMon Agent joint operation**: automated Linux container
   coexistence uses the MirvMon path/service/config/process stub and static
   disjointness checks; install both real products on a target host as a
   post-release check.
5. **PowerShell Ed25519 verifier** if `pwsh` is unavailable in CI; local run
   skipped it (CI normally provides `pwsh`).
6. **Production signing/release**: owner must provision the Ed25519 private
   key in secret custody, back it up safely, and configure the
   `AGENT_SIGNING_KEY` GitHub Actions secret as documented in
   [agent-operations.md](agent-operations.md). The manual release workflow then
   builds all artifacts, signs the manifest with `mirv-agentsign`, embeds the
   public keyring/security floor and catalog into the exact verified image, and
   publishes only after explicit approval. Repository default catalog/key
   remains fail-closed; no release is published by this stage. Publication is
   never triggered by branch push (preview workflow is manual).
7. **Real external network/TLS/proxy conditions**: unit tests cover TLS
   enforcement/redirects/timeouts/proxy/user-agent and local Compose covers DB
   outage recovery; real customer HTTPS/reverse-proxy/PKI/proxy path remains a
   deployment check (documented in `deployment.md`).

## Release signing automation (TMS #300)

The manual release workflow now integrates the existing build scripts,
`mirv-agentsign`, embedded artifact catalog and Ed25519 verification without
adding a new service or architecture. One-time owner key setup and safe backup
are documented in [agent-operations.md](agent-operations.md). Local
verification with a disposable test key (`tests/agent-release-smoke.sh`, CI
job `agent-release`) passed on 2026-12-27: all 11 supported artifacts were
built reproducibly, signed, staged with the derived public key in scripts, and
served unchanged from the exact server image; missing/malformed/unsafe key,
tampered signature, wrong key, missing artifact and mismatched image manifest
were rejected. `mirv-agentsign verify` has dedicated unit coverage. No
production signing key was generated, no secret was read or changed, and no
release/image/tag was published; exact final commit CI is tracked in TMS #300
and PR #10. Owner key provisioning, independent acceptance and explicit
publication approval remain open.

## Reproduce the local checks

```sh
# Agent module (pinned CI images; use separate cache dirs/containers as in CI)
#   golang:1.26.12-bookworm@sha256:d82c8c8...
#   golang:1.20.14-bookworm@sha256:9fa91011...
# inside agent/: go mod verify; go test ./...; go vet ./...; go test -race ./...
#   cross-compile all Windows test packages + linux-arm64/windows-amd64 builds
#   govulncheck@v1.11.0 ./... (Go 1.26.12: no vulnerabilities found)
node --check prototype/app.js
node --check prototype/agent/agent.js
node tests/mirv-agent-schema-smoke.mjs
node tests/agent-prototype-smoke.mjs
./tests/agent-installer-smoke.sh
./tests/agent-release-smoke.sh   # disposable test key; full signing/catalog/image path
./tests/compose-smoke.sh          # includes restore/upgrade/agent/matching/browser smoke
```

CI on PR #10 (branch `agent-0.5-control`) runs the same required jobs:
`prototype`, `foundation` (frontend build/audit, root Go test/vet/race/vuln,
Vault DB integration, Compose smoke incl. upgrades/restore/Firefox browser),
agent tests (Go 1.26.12 and 1.20.14 with cross-test compilation and modern
vulnerability scan), reproducible builds for all four artifacts, installer
packaging/signature/Linux container e2e, and release signing/image embedding
smoke (`agent-release`). CI result for the final commit is
tracked in TMS #225; task #225 is not closed and no release is published until
all required checks are green and the owner approves release separately.
