# ADR 0021 — Independent MIRV Agent, protocol v1 and data ownership

Status: accepted by the owner and implemented through TMS stages #216–#225;
TMS #300 revised 27.12.2026 removes mandatory publisher signing and makes the
configured MIRV server the trust source (current branch schema 59, including
the `mirv_agent` foundation 035–048, Inventory identity 049–050, unsigned
artifact catalog migration 051, Inventory MCP parity migration 052,
Runbooks MCP parity migration 053, keyless enrollment approval migration 054,
inventory status links migration 055, PC adoption migration 056, peripheral
review migration 057 and explicit peripheral identity migration 058 and Linux memory facts recovery/
helper integration migration 059; TMS #352 prepared `v0.5.2`, TMS #380
published `v0.5.3`/`v0.5.4`/`v0.5.5` and TMS #381 prepares `v0.5.6` from schema 58). This
ADR supersedes the Agent direction in
ADR 0009, including the former remote activation and MirvMon integration
direction. `v0.5.1` was published on 29.12.2026 (tag `v0.5.1`, schema 53);
future release publication remains an explicit owner gate and branch pushes
never publish releases. Related tasks: #213, #215, #216–#225, #300, #351,
#352 and #380.

## Owner decisions recorded

1. Windows legacy build is mandatory; compatibility must be no worse than
   MirvMon v0.10.2. The audited MirvMon v0.10.2 baseline (Windows 7 SP1,
   8, 8.1, Server 2008 R2 SP1, 2012, 2012 R2; legacy Go 1.20.14 pinned
   toolchain; x64 `GOAMD64=v1`; CI matrix details) is recorded in
   [docs/agent.md §1.1](../agent.md#11-verified-mirvmon-v0102-donor-baseline-sources-and-ci).
   MIRV pins the same legacy toolchain and uses Go 1.26.12 for modern/Linux
   builds; stage 10 verifies cross-compilation, all Windows-tagged test
   compilation, dependency/vulnerability scanning and available Linux
   installer/runtime checks. Real target-OS runtime checks unavailable on
   tomas are declared, not confirmed, are not a blocker for the 0.5.0 release
   decision, and are post-release owner practical tests (TMS #225).
2. Linux amd64 and arm64; installers are DEB, RPM and a universal shell
   script.
3. Newly discovered devices are candidates by default. Auto-create is an
   explicit optional organization policy only.
4. Scheduling supports a simple form (interval or time of day) plus CRON.
   Snapshot history records only changed inventory states for the full
   lifetime of the PC agent record with no time-based snapshot retention
   (owner decision 25.12; other data retention is unchanged).
5. Registration keys exist at instance and organization scope. Agent
   credentials are individual. Per TMS #352 (0.5.2), keyless registration
   with administrator approval is the default: a persistent cryptographic
   host identity enters a rate-limited pending queue, an administrator
   chooses an organization and approves/rejects, and only approval issues an
   individual credential; registration keys remain as optional bootstrap-only
   automatic registration. Configured install packages embed the server URL
   (and key only for automatic mode) without keys in URLs/logs/shared cache.
6. MCP agent management is part of v1 with ACL and audit, and never exposes
   secret values or credentials.
7. Updates are accepted only from the agent's configured MIRV server over
   TLS (or explicit loopback development), with size/SHA-256/platform/version
   checks and rollback. The server is the trusted update source; no publisher
   PKI, developer/instance keys, key rotation or signing secrets are used
   (owner decision 27.12.2026). Compromise of the server is an accepted risk
   for distributing updates; administrators trust the MIRV image they deploy
   and control its updates.
8. Remote activation through MirvMon and any integration with MirvMon are
   completely excluded. MirvMon is only a source-code donor; its runtime,
   server, agent and API are not used or shared.

## Context

MIRV needs an autonomous inventory agent for Windows and Linux without adding
services, a broker, a search server or a MirvMon dependency. The existing
MirvMon Go agent is a useful implementation donor (outgoing HTTPS polling,
local queue, atomic configuration, service/installer patterns and self-update
structure), but its monitoring and management scope is deliberately not part
of M.I.R.V.

The former ADR 0009 direction (existing shared MirvMon agent with monitoring
modes and remote activation) is withdrawn. Existing MirvMon installations
remain independent, and both agents may be installed on the same host only as
separate products with disjoint names, packages, services, directories,
keys and network namespaces.

## Decision

### Product and repository boundary

- MIRV Agent is an independent product in this repository under `agent/`, a
  separate Go module `github.com/mirivlad/MIRV/agent`, binary `mirv-agent`,
  and its own license/notice file. Code copied or adapted from MirvMon keeps
  the MIT copyright and permission notices.
- MirvMon runtime/server/agent code is not linked, imported as a runtime
  dependency, called through a broker, or integrated by API. No remote
  activation, paired-instance enrollment from MirvMon, shared configuration
  channel or shared update channel exists.
- Every name is disjoint from MirvMon: `/opt/mirv-agent`, `/etc/mirv-agent`,
  `/var/lib/mirv-agent`, `mirv-agent` service/user/package, Windows
  `ProgramFiles\MIRV\Agent`, `ProgramData\MIRV\Agent`, service `MirvAgent`.
  No inbound port or local listener is opened; only outgoing HTTPS is used
  (loopback HTTP is allowed only for explicit development).
- The agent has no continuous monitoring, metrics, probes, website checks,
  service/process management or arbitrary shell capability. Its capability
  list is explicit and versioned.

### API namespace and trust boundaries

Three route groups are reserved and must not overlap MirvMon or existing MIRV
routes:

- `/api/v1/mirv-agent/*` — agent-facing API, authenticated only by an
  individual agent Bearer credential (`mirva_...`). Cookies, browser
  sessions, CSRF headers and MCP/OAuth tokens are rejected there. The
  middleware accepts an agent credential only on this prefix and only for the
  agent's own registration, requests, snapshots, diagnostics and update
  downloads.
- `/api/v1/agents/*` — browser administrator API with the ordinary session,
  exact Origin and `X-MIRV-CSRF` checks, organization ACL, `request_key`
  idempotency and revision checks. Roles: owner/admin/editor write; viewer
  reads; instance administration alone grants no access to another
  organization's assets or agents.
- `/api/v1/mirv-agent/artifacts/*` — read-only installer/package
  downloads and generic installer scripts/manifest. The configured MIRV
  server is the trust source; the catalog contains versions, sizes and
  SHA-256 digests without publisher signatures. Generated install
  commands embed the server URL and a one-time registration key only in the
  authenticated key-creation response, never in a server GET URL or log.

The complete endpoint, payload and error contract is in
[docs/agent.md](../agent.md). The agent API never reaches
`/api/v1/inventory/*`, `/api/v1/vault/*`, `/api/v1/runbooks/*`, `/mcp`,
`/oauth/*` or `/.well-known/*`. MirvMon `/api/v1/agent/*`, `/agent/*`,
`/api/v1/management/*`, `/mcp` and OAuth namespaces are never reused.

### Protocol and snapshot v1

- Enrollment exchanges a registration key for an individual credential and
  fixes the agent's organization. The organization cannot be changed in
  place; re-enrollment is required.
- The agent polls `/api/v1/mirv-agent/config` with default 60-second jittered
  intervals. The response carries configuration revision, effective schedule,
  pending/running requests, server time, limits and allowed capabilities.
- Requests are a fixed set (`inventory`, `config`, `diagnostics`, `update`)
  with simple `pending|running|succeeded|failed|canceled` states, UUID
  idempotency and one result per request. There is no lease, renewal, expiry
  or arbitrary shell/path/flag execution.
- Snapshots use versioned JSON Schema v1 with `schema_version: 1`, UUIDv4
  `sample_id`, `source` (`agent` or `offline`), timestamps, collector/agent
  versions, sections, warnings and errors. Unknown facts are null or absent,
  never zero or false. Unknown future fields do not break v1; known fields
  are strictly validated. Server limits, redaction and gzip compression apply.
  Per owner decision 25.12 the first agent snapshot is stored, later
  successful inventories are compared after path-scoped normalization of
  delivery metadata and known service-level volatile fields (boot time,
  observed IP addresses, peripheral connection state, diagnostics) and
  unordered collections; significant fields such as OS/software installation
  dates remain in the state. Only material hardware/software changes create a
  new historical snapshot; unchanged inventories update the last inventory
  time and keep a compact receipt in `agent_requests` so replay stays
  idempotent and same-sample conflicts are detected without storing full
  unchanged payloads. History and receipts are permanent for the lifetime of
  the agent record (including archive); no time-based snapshot retention
  applies. Migration 043's content-hash backfill may add one extra snapshot
  on the first collection after upgrading a pre-release database.
- Offline collection uses the same binary and collectors, requires no
  server URL, key, service, configuration or queue, and produces the same v1
  JSON with `source: offline`. Import validates and previews the file and
  feeds the same observation pipeline; it does not create an agent or an
  asset automatically.
- The canonical schema is
  [docs/schemas/mirv-agent-snapshot-v1.schema.json](../schemas/mirv-agent-snapshot-v1.schema.json);
  golden fixtures live in `tests/fixtures/mirv-agent/`.

### Data ownership: `mirv_agent` schema

- PostgreSQL is the only new persistence; no new service, broker or search
  engine. Migrations begin at 035, leave 001–034 untouched, are forward-only
  and are tested as an upgrade from v0.4.0-rc.2 (schema 34), v0.5.0 (schema 51),
  v0.5.1 (schema 53), schema 55 (0.5.2), schema 56 (0.5.3) and schema 57
  (0.5.4) and 0.5.5/58 to current schema 59 with populated data, repeated migration and
  restart. Migration 056 reuses existing primary inventory/link/ACL/audit/
  idempotency services for one-step PC adoption and standalone peripherals; it
  does not introduce a parallel accounting or matching subsystem. Migration 057
  separates peripheral strong identity from weak name fallback and validates
  explicit targets. Migration 058 limits automatic reuse to serial/inventory
  identity, counts normalized inventory_number as card strong identity, treats
  model/name/EDID as explicit-choice suggestions (with explicit create_new),
  preserves deliberate shared-printer reuse, and reports legacy weak/EDID links
  as open discrepancies without destructive correction; Linux GPU dedup uses
  the final endpoint PCI BDF and Windows disk matching requires a provably
  unique serial.
- Proposed schema `mirv_agent` owns registration keys, agent registrations,
  credentials, groups, schedules, requests/events, snapshots, normalized
  observations/identifiers, observation-to-asset matches, discrepancies,
  stock suggestions, import/request idempotency and agent audit.
- Accounting remains in `mirv_inv.assets` and stock remains in Inventory.
  Snapshots create observations and candidates only. Missing observed hardware
  creates a discrepancy/history event, never disposal or movement. Auto-create
  is off by default and, when enabled per organization, creates only an
  `unrecorded` Inventory card transactionally with an advisory lock and a
  repeat strong-identifier check.
- Matching uses normalized strong hardware identifiers (SMBIOS UUID, system,
  board, chassis, disk, DIMM, GPU, NIC and monitor serials). MAC, machine-id,
  installation id, hostname and IP are weak signals and never a sole match.
  Ambiguous or conflicting strong identifiers require an explicit user
  decision. Placeholder serial/UUID/MAC values are filtered.
- Stock suggestions require explicit confirmation and reuse the existing
  Inventory lifecycle transaction with version and request key.
- Runtime access is through `SECURITY DEFINER` functions in `mirv_agent`
  with fixed `search_path=pg_catalog`, no direct grants to `mirv_runtime`,
  forced RLS with explicit transaction-local identity context and append-only
  audit. Organization archive blocks agent API and enrollment and resumes
  after restore. Purge revokes keys/credentials and follows ADR 0014 with
  both detach and delete tested; minimal audit remains. External systems are
  never cascaded or deleted.

### Keys, credentials and inheritance

- Registration keys are either `instance` (created by an instance
  administrator, must carry or resolve an explicit active organization on
  enrollment) or `org` (bound to one organization, created by its
  owner/admin). They support label, optional department/location binding,
  absolute expiry or no expiry, use limit or unlimited, revocation, last use
  and use count. The secret is displayed once; only a digest is stored.
- Individual credentials are 256-bit random secrets prefixed `mirva_`, stored
  only as digests in the server and protected with owner-only file ACLs on the
  agent. Rotation supports a bounded overlap window; revocation, archive or
  deletion of the agent invalidates old credentials immediately.
- Schedule precedence is `individual > group > org > global`; each agent
  belongs to at most one group in v1. A disabled rule is an explicit
  override that suppresses scheduled runs for its scope; deleting it restores
  inheritance. Jitter is applied server-side when scheduled requests materialize.
- A goroutine in the existing MIRV process materializes scheduled requests
  using a PostgreSQL advisory lock, with unique `(agent, schedule, due time)`
  keys to prevent duplicates or storms on restart. No new scheduler service
  is introduced.

### Updates

Updates are accepted from the configured MIRV server only; there is no
publisher signature or embedded public key. The server catalog supplies one
manifest entry per artifact with version, artifact, OS, architecture, size,
min-version, SHA-256 and publication time. The unprivileged agent downloads
only from the configured origin over verified TLS with bounded size/time,
verifies artifact SHA-256, size, platform, artifact name, semantic version and
min-version, stages the candidate with private permissions and writes the
protected handoff request/marker. A narrow privileged helper revalidates the
handoff, staged file ownership/permissions, size/SHA-256, installed/candidate
identity and version; it keeps `.previous`, atomically replaces the binary,
restarts the service and confirms fresh target-version health. Any failure
restores `.previous`, restarts and confirms the previous version before
reporting `rolled_back`/`rollback_completed`; inability to restore confirms
`failed`/`rollback_failed`. Already-installed target skips reinstall; version
mismatch is terminal failure requiring a new request (no retry loop). The
server recognizes update success only when the reported actual version
matches the target. MirvMon is not an update source. Existing signed-build
agents that still require publisher signatures cannot consume the unsigned
catalog and require a manual reinstall/package upgrade; their config,
identity and credentials are preserved by the new installer where supported.

### MCP and UX

- MCP in v1 shares the authorized service layer, explicit organization scope,
  idempotency, optimistic versions and audit. Read and permitted management
  tools for agents/schedules/groups/requests/discovered devices do not expose
  registration secrets, individual credentials or secret values. Creation or
  rotation of a secret through MCP is not allowed.
- The UX prototype in `prototype/agent/` covers agents, registration keys,
  installation, agent card, schedules, addressed requests, offline JSON import
  and the #222 discovered-device/matching/stock design. The stage 9 production
  admin UI in `web/` implements agents, registration keys, installation,
  schedules, addressed requests, offline JSON import, changed-state raw
  snapshot list/section/JSON/download and (TMS #222, migrations 044–048)
  discovered-device matching, primary inventory of host/components, manual
  resolution, discrepancies, organization policy and strict stale-checked
  stock suggestions plus persisted composition reconciliation proposals
  (the snapshot-retention setting is removed per owner decision 25.12). Both
  follow desktop/mobile, light/dark, keyboard/a11y, empty/loading/error
  states, RU/EN, local per-module organization filters defaulting to all
  accessible organizations, no global organization selector and no duplicate
  breadcrumbs; `web/agents-smoke.mjs` covers the production flows.

## Threat model summary

The full model is in [docs/agent.md](../agent.md). Primary mitigations:
individual least-privilege credentials and hashed storage; separate agent
API middleware; TLS with verified same-origin redirect limits; server-trusted
updates verified by size/SHA-256/platform/version with atomic install and
rollback; bounded fixed collectors and redaction; size, rate and
request/rate-limit limits; explicit org scope plus RLS/SECURITY DEFINER;
append-only audit; no secrets in snapshots, logs, diagnostics, MCP or offline
JSON; no arbitrary execution or host listeners. Residual risks include a
compromised MIRV server distributing updates or reading inventory metadata
(not Vault secrets), a compromised host with agent credential until
revocation, and loss of local unsent data if the host disk is destroyed;
backups and restore are required. Owner accepts the server-compromise update
risk in exchange for no publisher key infrastructure.

## Consequences and gates

- ADR 0009 is superseded; architecture, roadmap and README must not describe a
  shared MirvMon agent, remote activation or MirvMon integration.
- Implementation was split into separately approved tasks (server schema/API,
  agent module, collectors/import, requests/schedules, server-trusted updates,
  installers/e2e, admin UI/MCP, verification/docs). Stage 10 (TMS #225)
  records the verification matrix and results in
  [docs/agent-verification.md](../agent-verification.md), operator
  installation/operations/recovery in
  [docs/agent-operations.md](../agent-operations.md), and validated examples
  in [`agent/examples/`](../../agent/examples/README.md).
- Automated coverage includes migration upgrade/restore (through schema 59),
  ACL/cross-tenant negatives, offline queue/retry/dedup, matching/conflicts,
  unsigned update/rollback and full install/update path, Linux
  installer/package/script install-upgrade-uninstall and MirvMon
  path/service coexistence, and browser UX checks in both themes/locales.
  Real runtime checks on unavailable target OSes (including Windows
  7/8/8.1 and Server 2008 R2/2012/2012 R2, modern Windows, and arm64
  hosts) are declared, not confirmed, and are post-release owner practical
  tests per TMS #225.
- Release publication (tags/images/GitHub release) requires explicit owner
  approval. The manual `workflow_dispatch` release workflow (TMS #300)
  builds all supported agent artifacts, embeds the unsigned catalog/installers
  in the image, verifies the exact published image and publishes the release
  without signing keys or GitHub secrets. `v0.5.0` was published on 27.12.2026;
  future releases remain owner-gated, and branch pushes or ordinary CI never
  publish releases. Release builds require an explicit validated `min_version`
  (0.5.0 for `v0.5.1` and recommended for `v0.5.2`–`v0.5.6`) so self-update
  from v0.5.0+ remains compatible; `v0.5.1`–`v0.5.5` were published on
  29–30.12.2026 and `v0.5.6` remains owner-gated.
  Compatibility limits with earlier signed-build agents and bootstrap files
  are documented in [agent-operations.md](../agent-operations.md).
