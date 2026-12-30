# MIRV Agent (`agent/`)

Native outbound-only inventory agent for MIRV. It is an independent Go module
(`github.com/mirivlad/MIRV/agent`) and binary (`mirv-agent`), adapted from the
MirvMon v0.10.2 Go agent as a source-code donor. MIT notices are preserved in
[`LICENSE-MIT`](LICENSE-MIT) and [`NOTICE`](NOTICE). There is no runtime
dependency on MirvMon, no shared services, paths, keys, queues or API routes,
and no remote activation through MirvMon.

The authoritative protocol, API, schema, ACL, update and verification contract
is [`docs/agent.md`](../docs/agent.md) with [ADR 0021](../docs/adr/0021-mirv-agent.md).
The module implements the stage-3 scaffold, the stage-4 full host
inventory collectors and snapshot v1 format, the simplified request
control plane (revised TMS #230), self-update/rollback implementation
(stage 6, server-trusted per TMS #300), universal Linux/Windows installer
packaging (stage 8), and stage 10 verification/documentation (TMS #225).
Operator installation, operations, backup/restore and troubleshooting are in
[`docs/agent-operations.md`](../docs/agent-operations.md); validated
configuration/bootstrap examples are in [`examples/`](examples/README.md);
verification results and declared/unconfirmed scenarios are in
[`docs/agent-verification.md`](../docs/agent-verification.md). The manual
release workflow builds, embeds and verifies the unsigned artifact catalog
without publisher keys or signing secrets. `v0.5.1` was published on
29.12.2026 (schema 53), and `main` prepares `v0.5.2` (schema 55) with keyless
approval registration and configured packages; `v0.5.0` was published on
27.12.2026. Owner acceptance/publication approval remains an explicit owner
step for future releases, and branch pushes never publish releases.

## Stage 3 and 4 scope

Implemented:

- Strict JSON configuration (`0600` on Unix; protected SYSTEM/Administrators
  DACL on Windows), atomic durable config writes (post-rename sync failures
  are surfaced as safe `CommittedError` diagnostics without hiding them or
  diverging memory from the commit point), remote schedule/revision
  application and loopback-only HTTP development exception.
- Outbound HTTPS transport to `/api/v1/mirv-agent/*`: bearer credential,
  system + embedded Mozilla roots, TLS 1.2+, proxy support, same-origin-only
  bounded redirects, bounded responses, per-request timeouts and deterministic
  exponential backoff capped at 5 minutes.
- Enrollment exchange from a protected one-time bootstrap file, atomic config
  write and bootstrap deletion only after durable configuration.
- Single actual snapshot store: each new snapshot atomically replaces the
  current one (atomic rename is the commit point; pre-commit failures keep
  the previous snapshot, post-commit sync warnings are applied and reported
  so memory and disk never diverge, 0600), pending delivery never blocks a
  due collection and a new snapshot replaces the pending one, legacy FIFO
  `queue.json` arrays migrate atomically to the newest snapshot, confirmed
  delivery is persisted by sample_id and digest in `snapshot-delivery.json`
  so restart does not re-upload a confirmed snapshot while undelivered
  snapshots are redelivered with the same sample_id, upload receipts confirm
  delivery only when the returned sample_id equals the sent snapshot (a
  foreign/malformed UUID is a retryable unconfirmed delivery), mandatory
  `Once` succeeds only after confirmed acceptance, negotiated snapshot/result
  limits are enforced locally, persisted last collection time, one collection
  at a time, and only the latest actual snapshot retained while offline (no
  FIFO).
- Bounded, redacted snapshot v1 collectors for Linux (amd64/arm64) and Windows
  (modern and legacy amd64): system/SMBIOS/BIOS/baseboard/chassis, CPU, DIMM,
  disks/volumes, GPUs, NICs, EDID monitors, OS, software, USB/Bluetooth/printer
  peripherals and virtualization. Placeholder values are filtered; unknown
  facts stay absent/null; documents, history, passwords, license keys, command
  lines and arbitrary files are never collected. Production collection runs
  in one short-lived same-binary `collect-worker` child process with a strict
  startup gate and allowlisted environment (no configuration, credentials,
  network or recursive startup); the parent owns the real deadline, bounded
  stdout/stderr, canonical JSON validation and snapshot persistence so the
  previous snapshot survives failures. Unix workers are separate process
  groups: termination signals the whole group (`kill(-pgid, SIGKILL)`)
  and never signals individual scanned PIDs, so a reused PID/PGID cannot
  be signaled. There is no pidfd-based PID reservation; after the leader is
  reaped, `/proc` is used only to classify members of the owned process
  group and `kill(-pgid, 0)` probes group identity, with bounded entries and
  fail-closed uncertainty. Containment is held until the kernel reports the
  group gone, an unreapable worker degrades collection and blocks new workers
  until it exits, and a single bounded reaper (20ms..500ms backoff) drives
  the wait. Windows
  workers are assigned to a Job Object with `KILL_ON_JOB_CLOSE` before
  collection starts, job containment (`ActiveProcesses==0`) is checked
  before the handle is released, fail closed when isolation fails, and
  stay Go 1.20 compatible (cross-built, not runtime-verified in CI).
  Repeated timeouts do not leak goroutines, descriptors, handles or
  processes. Registry enumeration accepts
  partial names with `io.EOF`, rejects other errors, caps names, and all
  directory/source reads and child process trees are bounded.
- Offline `mirv-agent collect --output` requires no URL or credential, writes
  only the requested `0600` output file and emits `source=offline`.
- Golden snapshot fixtures for Linux and Windows collector output
  (`internal/collector/testdata/golden/`: Linux amd64/arm64 and Windows
  modern/legacy amd64) validated against the canonical v1 JSON Schema by
  `tests/mirv-agent-schema-smoke.mjs`; server upload/import
  preview, idempotency, conflict, gzip storage and retention are covered by
  the existing API and smoke tests.
- Configuration/request polling, fixed server-addressed request handling
  (`inventory`, `config`, `diagnostics`, `update` scaffold), one terminal
  result per request with UUID idempotency and authentication pause on
  401/403. Repeated inventory requests, even with the same request UUID,
  always collect fresh current state and upload a new `sample_id`; no
  execution result is cached, while server-side delivery idempotency by
  `sample_id` remains for retries of the same snapshot. There is no lease,
  renewal, expiry or universal local command journal.
- Cached schedule evaluation shared with PostgreSQL semantics: classic cron
  DOM/DOW OR and `0/7` Sunday union, ten-year rare-date search (including
  2096-2104), DST gap skips and overlap enumeration, and deterministic MD5
  jitter identical to the server SQL implementation.
- Self-update and rollback: state machine (`pending -> accepted ->
  downloading -> installing -> awaiting_restart -> succeeded|failed|
  rolled_back`), bounded authenticated same-origin download from the
  configured MIRV server over verified TLS with size/time and SHA-256
  verification, platform/artifact/semantic-version/min-version checks. The
  configured server is the trust source (owner decision 27.12.2026); there
  is no publisher signature, embedded public key or key rotation. A
  privileged `apply-update` helper revalidates the protected handoff request,
  staged file ownership/mode, size/SHA-256, version and candidate identity,
  copies the installed binary to `.previous` and atomically replaces the
  installed path (never leaving it absent between renames; the Linux
  systemd/SysV watcher and helper/CLI recovery restore `.previous` on Linux
  and Windows if an interrupted legacy state left it missing), stops and
  restarts the Linux systemd/SysV or Windows service, confirms fresh
  target-version health written after restart, and restores `.previous` on
  start/install/confirmation failure. `rolled_back`/`rollback_completed` is
  reported only after the previous binary is restored, restarted and
  confirmed with fresh health after that restart; otherwise rollback is
  recorded as `failed`/`rollback_failed`. External version probes and Linux
  service/watcher commands are bounded by timeouts and output limits.
  Interrupted installation after replacement is recovered by restoring
  `.previous` and re-applying through the verified path. Linux watchers are
  the `mirv-agent-update.path`/`.service` units or the SysV
  `mirv-agent-updater`; updates fail closed when no watcher is available.
  Applying an update persists `awaiting_restart` and reports pending; startup
  reconciliation verifies the actually running version/artifact/binary
  SHA-256 before reporting success or diagnosing mismatch, and the reconciled
  result is reported on the next regular API cycle when the update request is
  polled again; repeated requests report the reconciled state without
  re-applying. Update results report the actual running version: an agent
  already at the target version does not reinstall and reports
  `already_installed`, and the server accepts success only when the actual
  version matches the target (mismatch or non-succeeded outcomes become
  terminal failure without an automatic retry loop). Success depends on the
  actual running identity, never on a lease or expiry.
- Secret-safe health state and diagnostics redaction.
- CLI: `run`, `check`, `once`, `enroll`, `collect`, `install`, `uninstall`,
  `apply-update`, `version`.
- Linux service/updater templates: `packaging/linux/mirv-agent.service`
  (systemd), `mirv-agent-update.path`/`mirv-agent-update.service` (root
  oneshot watcher on the atomic `update-handoff` marker), and SysV
  `mirv-agent.init`/`mirv-agent-updater.init`; the templates are embedded
  into the binary as the single source for installers and packages. Windows
  service hosting uses SCM service name `MirvAgent`. The native `install`
  command creates the product dirs/user, installs the templates or service,
  consumes the protected enrollment bootstrap (or fixed URL/key properties),
  preserves existing credentials on upgrade and starts the service; the
  `uninstall` command stops/removes the service and explicitly preserves or
  removes local credentials/state (local removal only; server credential
  revocation remains the administrator API `POST /api/v1/agents/{id}/revoke`).
  The remote bootstrap installer verifies the artifact size/SHA-256 from the
  configured server catalog before executing downloaded code and delegates to
  this native installer.

Explicitly absent: monitoring, metrics, website probes, service/process
management, arbitrary shell execution, inbound listeners/ports, and MirvMon
runtime integration.

## Paths and names

| Item | Value |
|---|---|
| Binary / package | `mirv-agent` |
| Linux install/config/state | `/opt/mirv-agent`, `/etc/mirv-agent`, `/var/lib/mirv-agent` |
| Linux service | `mirv-agent.service`, `/etc/init.d/mirv-agent` |
| Windows install/state | `%ProgramFiles%\MIRV\Agent`, `%ProgramData%\MIRV\Agent` |
| Windows service | `MirvAgent` |
| API namespace | `/api/v1/mirv-agent/*` |
| State files | `queue.json` (the single actual snapshot; a legacy FIFO JSON array is migrated to the newest snapshot), `last-collection.json`, `snapshot-delivery.json` (confirmed delivery keyed by sample_id and digest), `health.json`, `update-state.json` beside `queue_path` |

## Target OS and toolchain baseline

Compatibility is no worse than MirvMon v0.10.2 (commit
`d75d33038e1d6d9f43c79eeb11ec448d367603f1`), recorded in
[`docs/agent.md` §1.1](../docs/agent.md#11-verified-mirvmon-v0102-donor-baseline-sources-and-ci):

- **Modern Windows x64:** Windows 10/11 and Server 2016/2019/2022/2025, built
  with Go 1.26.12 (`golang:1.26.12-bookworm` pinned by digest; same Go 1.26
  line as the donor baseline with security patches),
  `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 GOAMD64=v1`.
- **Legacy Windows x64:** Windows 7 SP1, 8, 8.1, Server 2008 R2 SP1, 2012 and
  2012 R2, built with Go 1.20.14 (`golang:1.20.14-bookworm` pinned by digest,
  the last Go release line supporting these systems), same `GOAMD64=v1` flags.
- **Linux:** amd64 and arm64, built with Go 1.26.12, `CGO_ENABLED=0`.
- **Module:** declares `go 1.20`; unit tests, race/vet, `go mod verify`,
  Windows-tagged test compilation and cross-builds are verified with both Go
  1.26.12 and Go 1.20.14 for the legacy Windows target, plus the pinned CI
  images above. The modern Go 1.26.12 build is also scanned with
  `govulncheck`.

CI cross-compiles all four target artifacts and all Windows-tagged test
packages with both toolchains, but does not boot target OS VMs. Per TMS #225,
unavailable real target-OS runtime checks (modern/legacy Windows, arm64 Linux)
are declared, not confirmed, were not a blocker for the v0.5.0 release, and
remain post-release owner practical tests; see
[`docs/agent-verification.md`](../docs/agent-verification.md).

## Build, test and artifacts

The module is self-contained under `agent/`:

```sh
cd agent
go test ./...
go vet ./...
go test -race ./...
```

Reproducible CI builds (`-trimpath -buildvcs=false`, deterministic ldflags)
produce distinct artifacts with SHA-256 sidecars:

- `mirv-agent-linux-amd64`
- `mirv-agent-linux-arm64`
- `mirv-agent-windows-amd64.exe`
- `mirv-agent-windows-legacy-amd64.exe`

The workflow job `agent-build` builds each artifact twice and compares them
byte-for-byte before uploading. `.github/workflows/preview-release.yml` remains
manual (`workflow_dispatch`) and is not triggered by branch pushes.

Installer packages are built from the same reproducible binaries:

```sh
# Linux DEB/RPM (amd64 + arm64)
agent/packaging/linux/build-packages.sh --version 0.5.0 --output dist \
  --amd64 dist/mirv-agent-linux-amd64 --arm64 dist/mirv-agent-linux-arm64
# Windows EXE (modern+legacy) and modern/legacy MSI
agent/packaging/windows/build-packages.sh --version 0.5.0 --output dist \
  --modern dist/mirv-agent-windows-amd64.exe \
  --legacy dist/mirv-agent-windows-legacy-amd64.exe
```

Stage 10 (TMS #225) adds verification/docs/examples; TMS #300 (revised
27.12.2026) integrates the existing build and unsigned catalog into the
manual release workflow (`workflow_dispatch`): it builds all supported
artifacts, embeds the manifest with versions/sizes/SHA-256/min_version and
installers in the image, verifies the exact published image, and publishes
the release without publisher keys or GitHub signing secrets. `v0.5.0` was
published on 27.12.2026 (schema 51). Release publication requires explicit
owner approval, the workflow requires an explicit validated `min_version`
input for publish (`0.5.0` recommended for `v0.5.2`, so installed 0.5.0/0.5.1 agents can
self-update), and `build-release.sh` requires `--min-version`. Branch pushes
never publish a release and the preview release workflow stays manual
(`workflow_dispatch`).

## Tests

Keyless enrollment uses a short-lived single-use server challenge bound to
the persistent Ed25519 identity and server origin; weak/small-order or
non-canonical Ed25519 public keys are rejected before signature verification;
challenge + signed fields
(including capabilities) are verified/consumed atomically with registration
or credential issuance, unauthenticated challenges and invalid keyless proofs
are limited by client IP (TCP peer by default; forwarding headers honored
only from an explicit trusted proxy allowlist with strict validation and safe
peer fallback), the identity quota applies only after a valid signature and
fresh challenge check, temporary 429 responses preserve pending state and
retry after bounded Retry-After, and pending queue cleanup uses a 24h
activity TTL.
The configured package smoke test `tests/agent-install-packages-smoke.sh`
verifies direct keyless/auto package downloads, embedded server URL/key,
`no-store` headers, package key validation errors (invalid/revoked/expired/
exhausted/mismatch/unbound instance), Windows EXE/MSI extraction, arm64
package metadata and real Linux DEB/RPM installs through pending approval and
inventory. The
installer smoke test `tests/agent-installer-smoke.sh` builds unsigned
test artifacts, packages and runs isolated Linux containers covering manifest
and artifact checksum negatives, binary/DEB/RPM install, unsigned update from
the configured server (version/hash/restart/backup and preserved config,
including `0.5.1 -> 0.5.2`),
upgrade, uninstall with credential preserve/revoke, preseed bootstrap 0600,
service account/health/first snapshot, and coexistence with MirvMon
paths/services. It also checks statically that the agent has no inbound
listener, no MirvMon runtime dependency/import and no MirvMon agent/management
API namespace. The release smoke test `tests/agent-release-smoke.sh` (CI job
`agent-release`) exercises the release build without keys: all 11 v0.5.2
artifacts with `min_version=0.5.0`, manifest/catalog validation, exact image
serving, install from the built server catalog, and negative
mismatch/missing/invalid scenarios.
Compatibility with earlier signed-build agents and bootstrap files is
documented in
[`docs/agent-operations.md`](../docs/agent-operations.md); no publisher keys
are generated in CI or on instances. The Windows PowerShell script parse and
installer selection check runs when `pwsh` is available; real Windows
MSI/EXE/legacy runtime install and rollback remain declared, not confirmed,
until post-release owner practical tests. The full verification matrix is in
[`docs/agent-verification.md`](../docs/agent-verification.md); configuration
examples (`examples/config-*.json`, `examples/bootstrap-*.json`) are validated
by `go test ./...` (`examples/examples_test.go`).

Unit tests cover config permissions (`0600`) and Windows ACL compilation,
strict JSON decoding plus legacy `queue_limit` acceptance, atomic replacement
with pre-commit/post-commit failure injection and real-file-change checks,
CommittedError propagation without secret leakage in config/enroll/update/
health/CLI, single-snapshot
replacement with fault injection (disk write/delete failures) and legacy FIFO
JSON-array migration, pending delivery not blocking due collection, multi-day
offline/restart recovery delivering only the latest snapshot, persisted
delivery state across restart/crash/replacement with no re-upload of confirmed
snapshots, upload receipt sample_id mismatch/foreign UUID handling, mandatory
`Once` rejecting permanent/local limit/inventory failures, redelivery/duplicate
receipts without duplicate sample_id or duplicate collection for one scheduled
request, negotiated snapshot/result limits, persisted last collection with
failure consistency including committed warnings, repeated same-UUID
inventory requests collecting fresh state with new sample_id, request
coalescing/cancel/result replay,
schedule DOM/DOW OR, rare dates 2096-2104, DST gap/overlap and shared jitter
vectors, health/diagnostic redaction, transport TLS enforcement, same-origin
redirect limits, timeout, backoff, response limits, 401/403 negative paths,
snapshot status classification, enrollment success/failure, collector output
plus worker-isolated real timeout/cancellation, inherited-output and
output-bound cleanup, repeated-cancellation leak checks, degraded-state
blocking and recovery, bounded own-PGID `/proc` classification plus
directory/registry partial-EOF checks,
update state/download/version/awaiting-restart crash-restart reconciliation
and mismatch diagnosis, actual-version reporting including already-installed
and restart-mismatch results, fail-closed manager behavior, runner
request/delivery/auth flows, and CLI exit codes. The Windows ACL test
(`internal/config/config_windows_test.go`) is build-tagged `windows` and
compiled for the Windows targets in CI; runtime execution requires a real
Windows host.

## Configuration

`config.json` is strict JSON with no unknown fields and contains no
monitoring/probe settings. Required fields include `server_url` (HTTPS origin,
or loopback HTTP only for development), `agent_id`, `org_id`, `credential`
(`mirva_` credential), `queue_path`, `config_revision`, `verify_tls` and
`enabled`. Optional fields: `department_id`, `location_id`, cached `schedule`
and `log_level` (`debug|info|warn|error`). See
[`examples/config-linux.json`](examples/config-linux.json),
[`examples/config-windows.json`](examples/config-windows.json) and
[`docs/agent-operations.md`](../docs/agent-operations.md). The removed `queue_limit` field is
accepted on load from existing configuration files (bounded legacy integer
`1..10000` or `null`), ignored, and never written again; any other unknown
field is still rejected.
On Unix the file must be owner-only (`0600`); on Windows the protected DACL
allows only SYSTEM and Administrators.
