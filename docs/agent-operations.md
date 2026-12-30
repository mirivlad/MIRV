# MIRV Agent — installation, operations and recovery

This guide is the operator manual for the independent MIRV Agent (`mirv-agent`)
included in this repository, version line `0.5.x`. The protocol, API, schema,
security model and threat model are authoritative in [`agent.md`](agent.md)
and [ADR 0021](adr/0021-mirv-agent.md). Verification evidence and the list of
scenarios still awaiting a real target host are in
[`agent-verification.md`](agent-verification.md). `v0.5.4` and `v0.5.5` were published on 30.12.2026
(schema 57/58); the current branch is prepared for `v0.5.6` (schema 59) on top
of `v0.5.5` and is not published yet.
The manual release workflow builds/embeds/verifies the unsigned artifact
catalog; future publication remains an explicit owner approval step and branch
pushes never publish releases. The configured MIRV server is the trust source;
no publisher signing keys are used.

MIRV Agent is not MirvMon and has no remote activation or runtime integration
with MirvMon. It installs disjoint paths, services, packages, keys and API
namespaces and can coexist with an existing MirvMon Agent on the same host.

## Supported platforms and compatibility status

| Platform | Artifact | Automated status (0.5.x) |
|---|---|---|
| Linux amd64 (systemd and SysV fallback) | `mirv-agent-linux-amd64`, DEB, RPM, `install.sh` | Built and unit-tested with Go 1.26.12; binary/DEB/RPM/shell install, upgrade, uninstall, service account, first snapshot and MirvMon-path coexistence tested in isolated Linux containers. |
| Linux arm64 | `mirv-agent-linux-arm64`, DEB, RPM | Cross-compiled and unit-tested; DEB/RPM packages built. Runtime install/service checks remain post-release owner acceptance because no arm64 host is available on `tomas`. |
| Modern Windows x64 (Windows 10/11, Server 2016/2019/2022/2025) | `mirv-agent-windows-amd64.exe`, EXE, MSI | Cross-compiled and Windows-tagged tests compiled with Go 1.26.12; EXE/MSI packages built and inspected; PowerShell script parse and installer selection checked when `pwsh` is available. Real silent install, service, update and rollback runtime tests are **declared, not confirmed** until practical owner tests after release. |
| Legacy Windows x64 (Windows 7 SP1, 8, 8.1, Server 2008 R2 SP1, 2012, 2012 R2) | `mirv-agent-windows-legacy-amd64.exe`, legacy MSI | Cross-compiled and Windows-tagged tests compiled with pinned Go 1.20.14, matching the MirvMon v0.10.2 legacy toolchain baseline. Runtime install/service/update/rollback on legacy Windows is **declared, not confirmed** until practical owner tests after release. |
| Unsupported Windows | none | Windows Server 2008 without R2, 32-bit/x86 Windows and Windows 7 without SP1 are unsupported. |

Per TMS #225, unavailable real target OS tests (including legacy Windows) were
not a blocker for the 0.5.0 release decision and remain recorded as
unverified in the verification report. The owner performs practical tests on a
non-critical working host/server first after release. `tomas` is not used as a
VM or test stand.

## Requirements

- MIRV server with migrations through the current schema (published v0.5.1
  schema 53; `v0.5.2` schema 55; `v0.5.3` schema 56; published `v0.5.4`
  schema 57; published `v0.5.5` schema 58; current branch/`v0.5.6` schema 59:
  agent foundation 035–048, Inventory identity 049–050, unsigned artifact
  catalog 051, Inventory MCP parity 052, Runbooks MCP parity 053, keyless
  enrollment 054, inventory status links 055, PC adoption 056, peripheral
  review fixes 057, explicit peripheral identity fixes 058 and Linux memory
  facts recovery/helper integration 059) and a valid HTTPS public
  origin
  (`MIRV_PUBLIC_ORIGIN`). The embedded artifact catalog must contain published
  artifacts before web/script/package downloads and updates can succeed; the
  repository default is empty and fail-closed, while published release images
  embed their exact release catalog.
- Outbound HTTPS (443) from the agent host to the MIRV origin. No inbound
  port, broker, local database or new server service is required.
- Linux: root for installation, systemd or SysV init with the packaged
  templates, `ca-certificates`. Packages and scripts are available for
  amd64/arm64.
- Linux: the main `mirv-agent` service runs as the unprivileged `mirv-agent`
  user. SMBIOS memory modules are read by the minimal root-only oneshot
  `mirv-agent smbios-collect` through fixed `/var/lib/mirv-agent/smbios-request`
  and `/run/mirv-agent-smbios/result.json` (root:mirv-agent `0640`), triggered
  by `mirv-agent-smbios.path`/`.service` (systemd) or `/etc/init.d/mirv-agent-smbios`
  (SysV). The helper has no network access, arbitrary paths or general CLI
  arguments; DMI file permissions are not changed. If unavailable, the
  snapshot reports `collector.smbios_unavailable` and old modules are not
  marked missing.
- Windows: administrator privileges for installation/service management.
  Service name is `MirvAgent`; product directories are
  `%ProgramFiles%\MIRV\Agent` and `%ProgramData%\MIRV\Agent`. The current
  accepted update helper design runs the Windows service as SCM LocalSystem
  with protected SYSTEM/Administrators ACLs; a later unprivileged service split
  requires an approved ACL/helper design (tracked as a post-acceptance item).
- Registration key created by an organization owner/admin (`org` scope) or by
  an instance administrator (`instance` scope, requires an explicit active
  organization on enrollment). The key secret is shown once and must never be
  logged, shared in tickets or stored in shell history.
- Optional organization, department and location bindings are UUIDs. For an
  `instance` key the organization must be supplied at enrollment; for an `org`
  key it is fixed by the key.

## Installation

### Configured packages from the install page (0.5.2, default)

Open **Agents → Installation** in the authenticated web UI. The page shows the
server's released version, platform, registration mode and ready download
links with short instructions; no artifact table, manifest, SHA-256, byte sizes
or manual configuration parameters are required.

- **Pending approval (default, no key):** download the package for the target
  platform. The server embeds its own origin URL into the package; no
  registration key is present. Linux install with `apt install ./mirv-agent-*.deb`
  (or the package manager/RPM), Windows with the EXE or MSI (normal elevation
  is requested; install runs without a console or questions). The service is
  installed, enabled for automatic start and started by the package. The
  agent generates a persistent Ed25519 identity, obtains a short-lived
  single-use server challenge and registers itself into **Agents → Pending
  approval**. Until an administrator chooses an organization and approves it,
  the agent has no API credential and no access to data or inventory
  mutations. Replayed, expired or foreign challenges are rejected without
  credential rotation; retry after a lost response uses a fresh challenge and
  keeps the same pending/approved agent id. Repeated connections with the same
  identity reuse the pending entry (no duplicates); a rejected identity is
  terminal and is never revived. Pending entries expire after 24 hours without
  activity (`last_request_at`); the 500-entry queue cap is enforced atomically
  and the queue has its own pagination in the UI. A temporary `429
  rate_limited` during first enrollment or later polling writes protected
  `pending-enrollment.json` with the same persistent identity and a bounded
  `retry_at` (Retry-After clamped to 1 s–5 min, malformed/missing defaults to
  30 s), consumes the bootstrap, starts the normal service and retries after
  the delay (also after a service restart). A rejected identity or invalid
  configuration remains terminal and is never reported as a successful
  inventory. Unauthenticated challenge creation (240 per 60 s) and invalid
  keyless attempts (60 per 15 min) are limited by the client IP; by default
  that is the TCP peer and all forwarding headers are ignored. Only an
  explicit `MIRV_TRUSTED_PROXIES` list lets a matching proxy supply
  `X-Forwarded-For` (right-to-left trusted chain, safe peer fallback), so
  several independent clients behind Nginx/NAT keep separate buckets. The
  per-identity enrollment limit (240 valid signed attempts per 15 min) is
  charged only after a valid Ed25519 signature and a fresh unused one-time
  challenge; replay/expired/foreign attempts consume no identity quota. On
  approval the server
  issues an individual credential and queues the first inventory request; the
  service completes enrollment and inventory automatically. The agent stores
  protected local state (`identity.json`, `pending-enrollment.json`, then
  `config.json`) beside its configuration.
- **Automatic registration with a key (optional):** create a registration
  key in **Agents → Registration keys**, or after reload enter a previously
  saved active key secret in the install page's protected password field
  (not stored in browser storage or URL). Use the automatic-mode buttons for
  the target platform. The server validates the key through the authenticated
  `POST /api/v1/agents/install-packages` (expiry, revocation, max uses,
  permissions and organization), embeds the server URL, key and
  organization/bindings only into the returned package, and never places the
  key in a URL, filename, response header, shared cache or log
  (`Cache-Control: no-store`). An organization key uses its own organization;
  an unbound instance key requires explicit organization selection
  (`organization_required`), while bound instance keys resolve their binding.
  Invalid/revoked/expired/exhausted keys return `invalid_registration_key`.
  After first enrollment the key is bootstrap-only, removed with the embedded
  bootstrap and never needed again.
- **Extra Shell/PowerShell variants** remain available on the same page for
  manual installation; they accept `--url` without `--key` (keyless) or with
  `--key` (automatic), write a protected bootstrap and verify the artifact
  size/SHA-256 before installing. Linux DEB/RPM packages contain
  `/etc/mirv-agent/embedded-bootstrap.json`; postinst consumes it (or a
  operator-supplied `/etc/mirv-agent/bootstrap.json` preseed takes precedence)
  and removes it. Windows EXE extracts the patched bootstrap into a protected
  temporary directory; MSI carries it in a hidden base64 property consumed by
  `install --bootstrap-base64`. Unpatched development artifacts without a
  release catalog fail closed.

### Web-generated commands

In the authenticated web UI open **Agents → Registration keys**, create a key
with scope/label/optional bindings/expiry/use limit, and copy the one-time
install command or artifact link. The secret is displayed once; after
dismissing it only metadata remains. The server generates:

- Linux generic shell installer:
  `curl -fsSL https://<origin>/api/v1/mirv-agent/artifacts/install.sh | sh -s -- --url https://<origin> --key <mirvk_...> [--org UUID] [--department UUID] [--location UUID] [--format binary|deb|rpm]`
- Windows PowerShell script:
  `Invoke-WebRequest https://<origin>/api/v1/mirv-agent/artifacts/install.ps1 -OutFile install.ps1; .\install.ps1 -ServerUrl https://<origin> -Key <mirvk_...> [-Org UUID] [-Department UUID] [-Location UUID]`
- Direct DEB/RPM/EXE/MSI downloads from the artifact catalog
  (`/api/v1/mirv-agent/artifacts/manifest.json` and
  `/api/v1/mirv-agent/artifacts/<version>/<artifact>`).

The configured MIRV server is the trust source. The generic scripts select the
matching platform/artifact from the server manifest, download it over TLS
(loopback HTTP only for development), verify the artifact size and SHA-256,
write a protected one-time bootstrap file, and invoke the native installer.
They fail closed on malformed metadata, unsupported platform or checksum/size
mismatch. No publisher key or signature tooling is required. The registration
key is never placed in a GET URL.

### Native binary installer

```sh
mirv-agent install --url https://mirv.example.org --key mirvk_... \
  [--org UUID] [--department UUID] [--location UUID] \
  [--config PATH] [--queue-path PATH] [--no-start]
```

Alternatively supply a protected preseed file (mutually exclusive with
`--url`/`--key`):

```sh
mirv-agent install --bootstrap /etc/mirv-agent/bootstrap.json
```

On Linux the native installer creates `/opt/mirv-agent/mirv-agent`, the
`mirv-agent` account/group, `/etc/mirv-agent` and `/var/lib/mirv-agent`,
installs `mirv-agent.service`, `mirv-agent-update.path/.service` and the SysV
fallback templates, performs enrollment once, writes `config.json` atomically
with `0600`, removes the bootstrap file only after durable configuration, and
starts the service. Re-running the installer on an existing installation is an
upgrade: existing configuration and credential are preserved, and the
supplied bootstrap is discarded instead of enrolling a second agent.

On Windows the installer creates the product/state directories and service
`MirvAgent`, consumes the protected bootstrap or `URL`/`KEY` properties, runs
the same one-time enrollment, sets protected ACLs, and starts the service. Use
the installer only on supported x64 Windows; the modern EXE chooses the binary
by Windows version, and separate modern/legacy MSI packages are provided.

### Linux packages (preseeded)

Both DEB and RPM run the native `install` during package scriptlets. For
noninteractive enrollment write the protected preseed file before installing:

```sh
install -d -m 0755 /etc/mirv-agent
install -m 0600 /path/to/bootstrap.json /etc/mirv-agent/bootstrap.json
dpkg -i mirv-agent_0.5.0_amd64.deb      # or rpm -Uvh mirv-agent-0.5.0-1.x86_64.rpm
```
Use the package version matching the release you are deploying (the command
above shows the published v0.5.0 artifacts; v0.5.1 packages use `0.5.1`, and
v0.5.2 packages use `0.5.2`; all preserve existing configuration and credentials
on upgrade). Server-configured packages from **Agents → Installation** embed
their bootstrap and do not need this preseed file; raw release packages retain
the unconfigured fallback when installed without a preseed.

Without a preseed file the package post-install invokes `mirv-agent install`
and enrollment waits for a bootstrap/config; clients must be configured before
they can contact the server. Package upgrades preserve existing configuration
and credentials. `apt remove`/`rpm -e` stop and remove the service/binary but
preserve local credentials and collected state by default. `apt purge` or
`MIRV_AGENT_UNINSTALL_CREDENTIALS=revoke rpm -e` removes local credentials and
state. Explicit shell uninstall:

```sh
install.sh --uninstall --preserve-credentials
install.sh --uninstall --revoke-credentials
```

### Windows EXE/MSI/PowerShell

- NSIS EXE: silent `/S`, optional `/URL=... /KEY=... /ORG=... /DEPARTMENT=... /LOCATION=...` or `/BOOTSTRAP=...`; uninstall with `/REVOKE=1` to remove local data/credentials, otherwise local data is preserved.
- MSI: silent `/qn` (add `/norestart` in automation), properties `URL`, `KEY`, `ORG`, `DEPARTMENT`, `LOCATION`, `BOOTSTRAP`; uninstall with `REVOKE=1` or `CREDENTIALS=revoke` for explicit local removal. `KEY`, `BOOTSTRAP`, `CREDENTIALS`, `REVOKE` and deferred `CustomActionData` are hidden from MSI logs; custom-action failures propagate as installation/uninstallation errors.
- PowerShell: `install.ps1 -ServerUrl https://<origin> -Key <mirvk_...> [-Org UUID] [-Department UUID] [-Location UUID]`; uninstall with `-Uninstall -Credentials preserve|revoke`.

Removing local credentials never revokes the server credential. Revoke the
agent in the MIRV admin UI/API (`POST /api/v1/agents/{id}/revoke`) separately.
Uninstalling one product never touches MirvMon paths, service, config or keys.

## Configuration and examples

Installed configuration is strict JSON at `/etc/mirv-agent/config.json`
(Linux, `0600`, owned by `mirv-agent`) or
`%ProgramData%\MIRV\Agent\config.json` (Windows, SYSTEM/Administrators ACL).
Unknown fields are rejected; the legacy `queue_limit` field is accepted on load
for upgrade compatibility and never written again. `queue_path` supports
`$VAR`/`%VAR%` environment expansion on the target. `verify_tls` must stay
true except for explicit loopback HTTP development. `agent_id`, `org_id`,
department/location bindings, credential, server URL, config revision,
schedule cache and enabled/log level are maintained by enrollment and remote
configuration; normally only an administrator edits the file for recovery or
advanced setup. Never log or copy `credential`.

Validated examples live in [`../agent/examples/`](../agent/examples/README.md):

- `config-linux.json` — Linux configuration with cached CRON schedule;
- `config-windows.json` — Windows configuration with cached time-of-day schedule;
- `bootstrap-linux.json` / `bootstrap-windows.json` — minimal preseed bootstrap shape.

The fake credential and key in the examples are intentionally non-secret
shapes and must not be used for real deployments. When hand-writing a config,
create it with mode `0600` (Windows ACL) and validate without network access:

```sh
mirv-agent check --config /etc/mirv-agent/config.json
mirv-agent check --config /etc/mirv-agent/config.json --server
```

The second form performs an authenticated `config` poll and exits with code 3
(`pending`) when the server is unavailable, credentials are rejected or the
agent is paused; use it only when you intend to contact the server. `version`
prints version, commit, build time, platform and artifact name.

`config.json` state beside `queue_path` (default `/var/lib/mirv-agent` or
`%ProgramData%\MIRV\Agent`) contains: `queue.json` (single current snapshot,
legacy FIFO array migrated atomically), `last-collection.json`,
`snapshot-delivery.json` (confirmed delivery by sample ID and digest),
`health.json` (secret-free status), `update-state.json`, protected update
handoff/staging files and `.previous` backup of the installed binary after an
update. `update-request.json`, `update-handoff`, `update-staged` and
`update-helper` are used by the privileged update path. Keyless enrollment
keeps `identity.json` (protected persistent private key) and, while waiting
for approval, `pending-enrollment.json` beside the config; both are mode `0600`
(Windows SYSTEM/Administrators ACL) and contain no server credential.
`pending-enrollment.json` may include `retry_at` after a temporary 429 so the
existing service resumes after the bounded Retry-After delay even across
restart. They are preserved on upgrades; uninstall with revoke removes them,
preserve keeps them.

## Daily operations

### Service and CLI

Linux systemd:

```sh
systemctl status mirv-agent.service
systemctl restart mirv-agent.service
journalctl -u mirv-agent.service --since today
```

SysV fallback: `/etc/init.d/mirv-agent start|stop|restart|status` and
`/etc/init.d/mirv-agent-updater` for the privileged update watcher. Windows:
Service Manager service `MirvAgent` (`Get-Service MirvAgent`,
`Restart-Service MirvAgent`; event log). The agent never opens an inbound
port and only initiates outbound HTTPS to the configured origin.

CLI commands and exit codes:

| Command | Purpose | Exit codes |
|---|---|---|
| `run --config PATH` | Run the foreground service loop (used by service manager). | 0 clean/restart-required, 1 runtime, 2 invalid, 3 disabled/auth/delivery pending. |
| `once --config PATH [--require-delivery]` | One collection/poll cycle; optional delivery confirmation for scripts. | Same; `--require-delivery` fails unless snapshot delivery is confirmed. |
| `check --config PATH [--server]` | Validate local config; with `--server` check authenticated config poll. | 0 ok, 2 invalid config, 3 server/auth/disabled pending. |
| `collect --output PATH` | Offline snapshot v1 without URL, credential, service, config or queue. | 0 ok, 1 collection failure, 2 invalid; writes `0600` output (or stdout). |
| `enroll --config BOOTSTRAP [--output-config PATH] [--queue-path PATH]` | Consume a protected bootstrap and write native config atomically. | 0 ok, 1 runtime/committed-warning, 2 invalid. |
| `install ...` / `uninstall ...` | Native installer/uninstaller described above. | 0 ok, 1 failure, 2 invalid. |
| `apply-update --config PATH --request PATH --installed PATH [--parent PID]` | Narrow privileged update helper invoked by watcher; re-verifies staged file ownership/mode, size/SHA-256, installed/candidate identity and version, replaces atomically, restarts and rolls back on failure. | 0 ok, 1 apply/rollback failure, 2 invalid. |
| `version` | Print build metadata. | 0. |

Do not invoke `apply-update` manually except for controlled recovery; the update
watcher/service performs it with the protected handoff. Records of update
progress are kept in `update-state.json` and reported through the server
request lifecycle (`pending → accepted → downloading → installing →
awaiting_restart → succeeded|failed|rolled_back`).

### Registration keys, credentials and organization lifecycle

- Keyless registration (default): the administrator reviews pending entries
  in **Agents → Pending approval**, chooses an active organization and
  approves or rejects. Approval creates the agent and initial enroll request
  in that organization; the persistent identity receives an individual
  credential without duplicate agents. Rejection is terminal for that
  identity. Unauthenticated challenge creation and invalid/replayed keyless
  attempts are rate-limited by the client IP. The TCP peer is used by
  default and forwarding headers are ignored; only peers explicitly listed in
  `MIRV_TRUSTED_PROXIES` may supply a validated `X-Forwarded-For` chain
  (other headers and malformed chains fall back to the peer). The identity
  enrollment quota is applied only after a valid signature and fresh
  challenge, so a foreign public key cannot exhaust a legitimate agent's
  quota. Pending entries are capped/coalesced to limit spam, and limits are
  sized for several agents behind one NAT/reverse proxy. `identity.json` is
  protected host state
  and must not be copied between hosts; removing it creates a new identity.
- `instance` keys are created by an instance administrator and must carry or
  resolve an explicit active organization at enrollment. `org` keys are bound
  to one organization and created by its owner/admin. Both support label,
  optional department/location binding, absolute expiry or never, maximum uses
  or unlimited, revocation, last-use metadata and audit; secrets are stored
  only as SHA-256 digests and shown once.
- Each agent has an individual `mirva_` credential. Rotation supports a
  bounded overlap window: the new credential works immediately, the old one
  expires after the overlap. Revocation or archive blocks the agent; restoring
  an agent archive does not resurrect a revoked credential. Rotating a
  credential after revoke requires a new enrollment or explicit rotation per
  API.
- Archiving an organization blocks its agents and enrollment with
  `403 organization_archived` and keeps history for restore. Restoring the
  organization resumes access. Permanent purge supports `detach` or `delete`
  per ADR 0014: agent operational rows/keys/credentials are removed, minimal
  audit/tombstones remain, and external Inventory assets are detached or
  deleted only by the chosen purge semantics, never cascaded from agent data.
- Agent archive/restore, revoke, credential rotation, manual inventory/
  diagnostics/config requests, schedules, groups, offline import, matching and
  stock/Inventory confirmations are available in the admin UI/API and audited.
  MCP management tools use the same authorized service layer, explicit
  `org_id`, role/ACL checks and audit; they never expose registration secrets,
  agent credentials or raw secret values, and creating/rotating a secret
  through MCP is not allowed.

### First PC inventory scenario (0.5.3, reviewed in 0.5.4/0.5.5)

1. Open **Agents -> Installation**, download the server-configured package (or
   use a registration-key command) and install it on the PC. Keyless
   registration is the default: approve the pending agent in **Agents ->
   Pending approval** and select its organization. Keep **Settings -> Agent
   policies** automatic card creation off unless explicitly needed; it is
   limited to systems with strong identifiers and is not required for this
   scenario.
2. After the snapshot is processed open **Agents -> Discovered devices ->
   Systems**. One row represents a discovered computer/system grouped by its
   stable observation, agent and organization, even when several PCs share a
   hostname. Filter by organization, accounting state or search; lists are
   paginated. Open the system card from the row (or from the agent card's
   current inventory result; the result keeps its own snapshot link).
3. Review the readable configuration: motherboard, CPU, total RAM (OS total is
   shown; module details are honestly marked unavailable when the unprivileged
   agent cannot read SMBIOS), disks, GPU, physical NICs and chassis when useful
   data exists. Connected monitors, printers, keyboards/mice and other
   peripherals are listed separately. Technical identifiers and raw facts are
   collapsed under **Technical identifiers and raw data**. Virtual interfaces
   (`veth*`, `docker0`, `br-*`, loopback and similar) are excluded from
   material composition, proposals and state changes while remaining in the
   raw technical snapshot.
4. Click **Accept into accounting** for a new PC (or **Link to existing card**
   when the card already exists). Fill the organization-scoped form: name
   (prefilled), PC/server type, optional inventory number (entered here;
   server-side uniqueness is checked), accounting state, employee from the
   Staff directory, department, location and custodian as needed. Employee is
   a directory record, not an asset. The preview shows the host, internal
   components and peripheral actions before the single confirmation. Strong
   identifier conflicts cannot be bypassed; a system without strong IDs shows
   an explicit confirmation warning and binds securely to the agent and
   observation. For existing cards use the preview/link action instead of
   changing the card's accounting fields.
5. The confirmation creates or links the PC and its internal components as
   primary inventory without stock movements; no per-component clicks are
   needed. Monitors/printers are standalone `peripheral` assets with optional
   inventory numbers linked to the PC; reliable existing cards are reused (a
   shared network printer is not duplicated per PC) and ambiguous candidates
   require a choice. Existing 0.5.2 monitor/peripheral cards stored as
   components are preserved and can be linked without rewriting them.
   Keyboards, mice and other peripherals can stay observed or
   be selected for accounting. Serial numbers are never invented. Same-model
   monitors with different serial numbers are separate cards; automatic
   reuse requires definitive serial/inventory strong identity. Model/name or
   EDID-only candidates are suggestions shown for explicit choice: select an
   existing card or explicitly create a new card; identical serial-less
   monitors remain separate. A serial-less shared printer card can be reused
   deliberately across PCs, but one model is not automatic proof of shared
   physical identity. If migration 057/058 finds an existing peripheral link
   with a conflicting/type/org/weak/EDID/unverified identity, it leaves the
   card and link untouched and opens an `accounting` discrepancy with reason
   `peripheral_link_review` (explanation shown in RU/EN); acknowledge it or
   correct the link manually after checking the devices.
6. The UI goes straight to the asset card. Verify inventory number, employee,
   location, internal composition, connected standalone peripherals, linked
   agent, latest snapshot, snapshot/change history, discrepancies and
   reconciliation proposals. Use **Back to systems** / **Open discovered
   system** to return without losing context. An unchanged rescan creates no
   duplicate snapshot, card or component; real component changes create
   proposals and never move stock automatically. Reinstalling the agent or
   re-registering it allows safe linking to the same card. A disk moved to
   another PC produces a move proposal instead of a duplicate card.
7. Organization policies are under **Settings -> Discovered-device policies**
   (owner/admin write, read-only otherwise). Global discrepancies, stock
   suggestions and composition reconciliation proposals remain available under
   **Discovered devices -> Discrepancies and proposals**; per-system copies
   are on the PC card and include filtered virtual-NIC junk from old snapshots
   without deleting history.

### Schedules, requests and status

Schedules have scopes `global < org < group < agent`; the highest-priority rule
wins and a disabled rule explicitly suppresses inherited runs. `kind` is
`interval` (seconds), `time` (`HH:MM` in the configured IANA timezone) or
five-field `cron` (DOM/DOW classic OR, `0`/`7` Sunday union; DST gaps skip and
overlaps are enumerated). Server-side jitter is materialized deterministically
when requests are created; the default global rule is 03:00 UTC with 300 s
jitter. The agent caches the effective schedule for offline fallback when the
server is unreachable. `agent.enabled` false stops collection/delivery.

Addressed requests are the fixed kinds `inventory`, `config`, `diagnostics`
and `update`, with states `pending|running|succeeded|failed|canceled`. There
is no lease, renewal, universal local command journal or arbitrary shell
execution. Pending requests of the same kind are coalesced (newer cancels
older pending); running requests can be canceled and late results are treated
as replayed canceled. Repeated inventory requests always collect fresh state
and use a new sample ID. Manual inventory requests from the agent card use the
same request mechanism; the agent picks them up on its next configuration
poll (the normal poll interval is 60 seconds) and the card updates with the
request state and result. The agent card shows connection status separately
from the latest inventory request state/time and a readable error reason. A
succeeded request links only to the snapshot resolved from its own
`result.sample_id` within the same org/agent (including unchanged-state dedup
receipts); failed/pending requests never borrow a previous snapshot, and the
last successful inventory is shown separately. Current linked assets and
discovered devices come from the latest stored snapshot in a separate block
because historical per-request binding may be unavailable; request/history
events are localized in RU/EN rather than raw event or error codes.
`health.json` and diagnostics are redacted and never contain credentials, URLs
with secrets or arbitrary host data.

Snapshot history stores the first snapshot and each later **changed** state
after normalization of delivery metadata and known volatile service fields
(boot time, observed IPs, peripheral connection state, diagnostics, unordered
collections). Unchanged deliveries update last-inventory time and keep a
compact idempotent receipt in `agent_requests`; they do not create a new
historical snapshot. Per owner decision 25.12, history and receipts are
permanent for the lifetime of the agent record; there is no time-based
snapshot retention or deletion. The organization policy API/DB field
`retention_days` remains for compatibility with default `365` and accepted
range `1..3650`, but it does not delete snapshots; the admin UI has no
snapshot-retention control.

### Offline collection and import

On a host without installing an agent (root/admin gives fuller data):

```sh
mirv-agent collect --output snapshot.json   # source=offline, mode 0600
```

Import from the authenticated web UI **Agents → Import** or
`POST /api/v1/agents/import/preview` then `POST /api/v1/agents/import` with
session/CSRF and organization write scope. The preview validates schema,
limits, warnings, duplicate/conflict state and candidate matches without
writing. Commit is idempotent by request key/content hash and feeds the same
observation/matching pipeline without creating an agent or asset
automatically. Newly observed devices are candidates; optional per-organization
`auto_create_unrecorded` creates only unrecorded cards transactionally with
strong-identifier recheck, and no accounting/stock/disposal changes happen
automatically. Stock/Inventory confirmations require explicit user action,
reason (where applicable), optimistic version/request key and recheck through
the existing Inventory lifecycle. Full contract: [`agent.md`](agent.md) §5.5,
§5.6, §7–§8.

## Updates and rollback

The configured MIRV server is the trust source for updates. Publisher
signatures, embedded public keys, key rings, rotation/revocation and GitHub
Actions signing secrets are not used (owner decision 27.12.2026). Compromise of
the server is an accepted risk for distributing updates; the administrator
trusts the MIRV image they deploy and controls its updates.

The server sends an `update` request only for agents with `self_update_v1`,
using the artifact catalog (version, artifact, os, arch, size, min_version,
SHA-256, published_at). The agent downloads only from its configured server
over HTTPS with verified certificates (the loopback HTTP development exception
is unchanged), enforces size/time limits, verifies the artifact SHA-256 and
size, checks platform/architecture, artifact name, semantic version and
min_version, stages the candidate with private permissions, and writes the
protected handoff marker/request. The privileged helper re-verifies the
handoff, staged file ownership/mode, size/SHA-256, installed/candidate identity
and version, keeps `.previous`, atomically replaces the binary without an
absent interval, restarts the service and requires fresh target-version health
written after restart. Any failure restores `.previous`, restarts and confirms
the old version before reporting `rolled_back`/`rollback_completed`; inability
to restore/confirm reports `failed`/`rollback_failed`. A target already
installed is reported `already_installed` without reinstalling; restart
version mismatch becomes `failed/version_mismatch` and requires a new request
(no retry loop). Configuration, `agent_id` and credentials are preserved.

An installed agent updates only from its configured server through the
existing managed request/update mechanism (administrator request or standard
update policy); there is no new update mode or publisher channel. Linux
readiness checks the installed systemd path unit or SysV watcher without
requiring root privileges to signal the root-owned watcher. The repository
default artifact catalog is empty and fail-closed; branch pushes and ordinary
CI never publish a release.

## Release build and manual publication

The manual release workflow (`.github/workflows/preview-release.yml`,
`workflow_dispatch` on `main` only) reuses the extension build/packaging
scripts, the embedded artifact catalog loader and the current verification
tests; no new architecture or signing infrastructure is introduced:

- `publish` requires a successful CI push run for the exact commit and a new
  release tag allowed by the tag policy. It requires no signing secret or key.
  It requires an explicit `min_version` workflow input, validated as a release
  version not newer than the tag (`0.5.0` for `v0.5.1`; recommended `0.5.0`
  for `v0.5.2`); `build-release.sh`
  requires `--min-version` and rejects missing, malformed or newer values so
  the manifest cannot silently block compatible agent self-updates. It builds
  all 11 supported artifacts (Linux amd64/arm64 binaries and
  DEB/RPM, Windows modern/legacy binaries, EXE and modern/legacy MSI), writes
  the unsigned manifest with version/os/arch/size/min_version/SHA-256/
  published_at for every artifact, and stages the catalog with `install.sh`
  and `install.ps1` for the image build context.
- It builds the server image from that staged catalog, runs the existing
  Docker Compose smoke suite against the exact locally built image, and
  verifies the image serves the exact manifest, all 11 artifacts and the
  scripts (with size/SHA-256 and no publisher-key assumptions). It then pushes
  the image, pulls the registry digest and requires the pulled image ID and
  revision/version labels to match the tested image before creating the
  GitHub release with Compose assets, manifest, install scripts and all
  artifacts, and before promoting `latest`. Missing or mismatched artifacts,
  manifest/catalog tampering and image/digest mismatch fail closed.
- `repair-latest` only repairs the `latest` alias for the newest already
  published release after checking the release, digest and image labels; it
  neither rebuilds nor changes artifacts and ignores `min_version`. Branch
  pushes never trigger the workflow and never publish images, releases or
  agent artifacts. `v0.5.0` was published on 27.12.2026 and `v0.5.1` on
  29.12.2026 with 11 unsigned artifacts whose manifest has
  `min_version=0.5.0`; `v0.5.2`–`v0.5.5` were published, and `v0.5.6` is
  prepared on `main` requiring independent review, green CI and owner
  approval.

### Compatibility with earlier agents and bootstrap files

- Existing registered agents keep their server records, configuration,
  `agent_id`, credentials, schedules and snapshot history. The new agent and
  installer preserve the installed `config.json` and credentials on upgrade;
  no re-enrollment is required for normal inventory/config/update behavior.
- Agents built from the earlier signed-catalog revision still verify
  Ed25519 signatures against embedded placeholder/public keys. They cannot
  consume the unsigned manifest/catalog for self-update or new-installer
  verification; update them by manually installing the new package/binary
  (or running the existing-deployment upgrade path) before relying on
  self-update. Their existing credential/config state is retained.
- Old one-time enrollment bootstrap files containing the removed
  `artifact`, `version`, `min_version`, `key_id`, `signature`, `sha256` or
  `size` fields are rejected by the new strict bootstrap parser; regenerate
  the bootstrap with the current installer or `mirv-agent install --url
  --key`.
- Server schema migration 051 replaces artifact catalog functions and clears
  old derived artifact metadata so the unsigned catalog is synchronized at
  startup; old update requests carrying `key_id`/`signature` payload fields
  are not valid new update requests and must be recreated. Registration keys,
  agent credentials, snapshots, audit and Inventory data are unchanged.

## Backup, restore and upgrade

### Server data

All MIRV Agent server state lives in PostgreSQL schema `mirv_agent` plus
related audit/Inventory records; there are no agent-specific files or volumes
on the server beyond the normal database. A consistent backup is a PostgreSQL
`pg_dump` plus a separate protected Vault root-key backup if Vault is used
(see [`deployment.md`](deployment.md), [`vault.md`](vault.md)). The dump
contains agent registrations, registration key/credential digests, schedules,
requests/results, changed-state snapshots compressed as `bytea`, observations,
matches, discrepancies, suggestions, policies and audit, but no plaintext
registration keys or agent credentials. Protect backups accordingly.

Before any schema upgrade, take a fresh dump and keep the Vault root-key backup
separate. Migrations 035–059 are forward-only and additive (agent foundation
035–048, Inventory identity 049–050, unsigned artifact catalog 051, Inventory
MCP parity 052, Runbooks MCP parity 053, keyless enrollment 054, inventory
status links 055, PC adoption 056, peripheral review fixes 057 and explicit
peripheral identity fixes 058 and Linux memory facts recovery/helper integration 059); never start an older binary on a newer schema.
`v0.5.0` is schema 51; `v0.5.1` is schema 53; `v0.5.2` is schema 55; `v0.5.3`
is schema 56; published `v0.5.4` is schema 57; published `v0.5.5` is schema
58; current branch/`v0.5.6` is schema 59 (056 adds peripheral classification,
virtual-NIC/CPU-frequency normalization, primary host accounting fields,
system-centric discovered APIs, adoption preview/adopt functions and asset
agent context; 057 fixes peripheral strong-identity matching and explicit
target validation; 058 adds normalized inventory-number strong identity,
final-BDF collector pairing, explicit `create_new` peripheral choice and
reports legacy weak/EDID/name links as
`peripheral_link_review` discrepancies without changing cards/links/history;
legacy data, cards, links, history and policies are preserved).
Migration 051 removes publisher signing
columns/functions and clears derived artifact rows for re-sync of the
unsigned embedded catalog; existing agent records, credentials, snapshots and
Inventory data are preserved. The supported rollback is restoring the pre-upgrade dump with the
matching old image; do not downgrade in place.
Upgrades from v0.4.0-rc.2 (schema 34), v0.5.0 (schema 51), v0.5.1 (schema 53),
schema-55 (v0.5.2), schema-56 (v0.5.3), schema-57 (v0.5.4) and earlier
supported releases are covered by CI; the
release workflow also checks the exact release image. The v0.5.0 regression populates Inventory, stock,
Runbooks attachments and agent data, verifies preservation after migration to
schema 53, re-runs the migration job, restarts the app and verifies MCP
access. Restoring an older dump reverts agent records/credentials to
that point in time: credentials rotated or revoked after the backup may become
valid again, and agents enrolled after it will get authentication failures.
Restore into an isolated stack first, verify non-empty agent data (agents,
keys metadata, snapshots/history, policies, audit, matches), then rotate or
re-enroll any affected agents/credentials before returning to service.

### Agent host local state and recovery

Agent local state is not the source of truth; the server holds registered
agents, requests, historical changed-state snapshots, observations and audit.
Back up local config only in a protected secret backup because it contains the
individual credential. A backup of local `queue.json`/`last-collection.json`/
`snapshot-delivery.json` can preserve an undelivered current snapshot or
offline collection timestamp; protect it as inventory metadata. Never copy
state between hosts or restore a config from another agent; agent identity is
bound to the individual credential and organization.

After restoring a config on a host whose credential is still valid:

```sh
mirv-agent check --config /etc/mirv-agent/config.json --server
systemctl start mirv-agent.service
```

If the credential is invalid/revoked, delete/rotate local config or reinstall
with a new registration key and enroll again; never reuse another agent's
credential. To recover authorization after restore or rotation, use the admin
UI/API for the affected agent. Uninstall with `--preserve-credentials` to keep
local data for investigation, or `--revoke-credentials` to remove local
secret/state after revoking server-side.

### Upgrade paths

- Server: use the standard Docker Compose/Portainer migration job; it runs
  migrations through the current schema (v0.5.0 is schema 51; v0.5.1 is schema
  53; v0.5.2 is schema 55; v0.5.3 is schema 56; v0.5.4 is schema 57; published
  `v0.5.5` is schema 58; current branch/v0.5.6 is schema 59) and then starts
  the app only after readiness.
  Migration 054 adds keyless enrollments/challenges/functions (single-use
  challenges, 24-hour stale-pending cleanup, atomic queue cap, package-key
  metadata validation), migration 055 adds request-specific snapshot
  resolution and last-successful/current result fields, migration 056 adds PC
  adoption functions/classification without rewriting existing data, migration
  057 fixes peripheral strong-ID/adoption validation, and migration 058 adds
  explicit peripheral choice (`create_new`), inventory-number strong identity
  and non-destructive review of legacy weak/EDID links; migration 059 adds
  memory-module slot identity, non-destructive backfill of missing memory facts
  from stored snapshots and unavailable-DMI carry-forward; existing agents,
  credentials, snapshots, keys, Inventory/stock/Runbooks and audit are
  preserved. Verify `/healthz`, `/readyz`, agent auth, and a scheduled/manual
  inventory request; for 0.5.5 also accept a discovered PC and review
  `peripheral_link_review` discrepancies in Discovered devices ->
  Discrepancies and proposals; for 0.5.6 verify Linux RAM modules through the
  privileged oneshot helper and non-zero installed memory diagnostics.
- Linux agent: install newer DEB/RPM or re-run `install.sh`/`mirv-agent
  install`; config/credentials are preserved and service restarts. Self-update
  refreshes host integration automatically: 0.5.6 installs/starts the
  `mirv-agent-smbios` systemd path/service or SysV watcher (or uses the fixed
  existing update watcher fallback on older systemd hosts). Package removal
  preserves local data unless purge/revoke is explicit and removes the SMBIOS
  watcher/templates/result files.
- Windows agent: run newer EXE/MSI; upgrade preserves config and credentials.
  Verify service `MirvAgent` and local health after upgrade.
- Self-update: use the admin request/update flow from the configured server
  catalog; check request result and `health.json` version, test rollback in a
  non-critical host before fleet rollout. `v0.5.2` artifacts declare
  `min_version=0.5.0`, so installed 0.5.0/0.5.1
  agents can self-update to 0.5.2 after the server catalog is updated; older
  agents below the declared minimum are rejected with `min_version_not_met` and must be upgraded manually.
  Earlier signed-build agents require a manual reinstall/package upgrade first
  (see compatibility notes above). Real update/rollback on Windows and arm64
  is a post-release owner check.

## Troubleshooting and safety

- `401 invalid_credential` / `403` on agent API: credential revoked/rotated,
  agent archived, organization archived, or wrong server origin. Check agent
  card/UI and organization state; do not paste credentials into logs.
- Enrollment failures `401 invalid_registration_key` / `403
  organization_archived` / `400 invalid_input`: key expired/revoked/exhausted,
  wrong org/department/location binding, missing org on instance key, or
  archived org. Create a fresh key or fix binding; rate limits apply by IP/key.
- Bootstrap remains after install/enrollment failure: inspect safe error
  output, ensure `server_url` is HTTPS/loopback-dev only, key format
  `mirvk_...`, and file mode `0600`/protected ACL; delete only your own
  bootstrap after successful enrollment (the installer does it automatically).
- Agent offline: inspect `health.json`, service logs, proxy/TLS trust and
  outbound connectivity; local `queue.json` keeps the single current snapshot
  and redelivers with the same sample ID after connectivity returns. Multi-day
  offline recovery delivers only the latest snapshot; `queue_limit` is ignored.
- Update failed/rolled back: inspect `update-state.json` and request result,
  verify the configured server, artifact size/SHA-256, platform/version and
  min_version, service health after restart and `.previous`; do not manually
  replace binaries while the watcher is active.
- Windows LocalSystem note: the current accepted helper requires the service
  token and SYSTEM/Administrators ACLs; treat this as documented residual
  design decision until an approved unprivileged split exists. Do not loosen
  permissions as a workaround.
- Security: registration keys and agent credentials never appear in logs,
  snapshots, diagnostics, MCP, exports, backups beyond protected storage, or
  repository. No publisher signing keys or GitHub signing secrets are used.
  Update trust relies on the configured server over verified TLS and artifact
  size/SHA-256/platform/version checks; protect the server image and registry
  accordingly. No remote activation through MirvMon or MirvMon runtime/API
  integration exists; do not add one.
- Verification and release: run the automated matrix in
  [`agent-verification.md`](agent-verification.md) and require green CI for the
  exact commit. Owner acceptance after release starts with a non-critical host
  and records real OS results (especially legacy Windows and arm64).
