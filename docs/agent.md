# MIRV Agent — stage 1 design contract (protocol v1)

Status: stage 1 design approved in TMS #216; server foundation, simplified
request control plane through migration 042 (revised TMS #230), agent
collectors/control plane, self-update/rollback (stage 6, server-trusted per
TMS #300), universal
Linux/Windows installer packaging (stage 8, TMS #223), the authenticated
admin browser UI (stage 9, TMS #224), Inventory matching/manual resolution/
primary inventory/discrepancy history/stock suggestions (stage 7, TMS #222,
migrations 044–048) and stage 10 verification/documentation (TMS #225) are
implemented in this repository. Automated checks, cross-compilation and
installer tests are documented in [agent-verification.md](agent-verification.md);
operator installation/operations/recovery is in
[agent-operations.md](agent-operations.md) and configuration examples are in
[`agent/examples/`](../agent/examples/README.md). The configured MIRV
server is the trust source; no publisher signing keys or GitHub signing
secrets are used. `v0.5.5` was published on 30.12.2026 (tag `v0.5.5`, schema 58, see
[release-0.5.5.md](release-0.5.5.md)), after `v0.5.2` and `v0.5.3`; earlier
notes are in [release-0.5.4.md](release-0.5.4.md), [release-0.5.3.md](release-0.5.3.md)
and [release-0.5.2.md](release-0.5.2.md). The current branch (schema 59,
including keyless approval migration 054, inventory result/history migration
055, PC adoption/hardware quality migration 056, peripheral review migration
057, explicit peripheral identity migration 058 and Linux memory facts
recovery/helper integration migration 059) is prepared for `v0.5.6`
([release-0.5.6.md](release-0.5.6.md)) and is not published yet. Keyless
registration with administrator approval is the default; optional
registration keys remain as bootstrap-only automatic registration, and the
server serves preconfigured packages with embedded server URL (and key only
for automatic mode). Future release publication remains an explicit owner
gate; the manual release workflow builds, embeds and verifies the unsigned
artifact catalog, and branch pushes never publish releases. Real target-OS
runtime checks that are unavailable on tomas (Windows and arm64 runtime
hosts) are declared, not confirmed, and become post-release owner tests per
TMS #225. The decision record is [ADR 0021](adr/0021-mirv-agent.md); TMS #213
is the parent task, #215 the technical project and #352 the 0.5.2 task.

This document is the single implementation contract for namespace, HTTP API,
database schema, keys/credentials/ACL, schedules, requests, snapshots,
offline import, updates, threat model and verification. Where another file
or an older direction conflicts, this document and ADR 0021 take precedence.
Server-addressed requests replace the former leased command queue, lease
tokens, expiry, delivery attempts and local command journal. Design and
history stay simple: the server writes addressed request rows, the agent
polls and executes supported requests sequentially, and reports one result.

## 1. Fixed owner decisions

| Area | Required decision |
|---|---|
| Windows | Modern Windows x64 (Windows 10/11, Server 2016/2019/2022/2025) and legacy Windows x64 (Windows 7 SP1, 8, 8.1, Server 2008 R2 SP1, 2012, 2012 R2) are both mandatory deliverables; compatibility must be no worse than MirvMon v0.10.2 (verified baseline in section 1.1). MIRV pins the legacy Go 1.20.14 toolchain and verifies cross-compilation/tests with Go 1.26.12 modern/Linux; real target-OS runtime checks unavailable on tomas are declared, not confirmed, and are post-release owner tests per TMS #225 (not a blocker for the v0.5.0 release). |
| Linux | amd64 and arm64; DEB, RPM and universal shell installer. |
| Discovery | Newly detected devices are candidates by default; auto-create is optional per organization and off by default. |
| Scheduling | Simple schedule (interval or time of day) plus CRON; snapshot history is kept for the lifetime of the PC agent record with no time-based snapshot retention (owner decision 25.12; other data retention unchanged). |
| Keys | Keyless registration with administrator approval is the default (persistent host identity, pending queue, individual credentials after approval); optional bootstrap-only registration keys at instance/organization scope remain for automatic registration. |
| MCP | Agent management is in v1 with ACL and audit; no secret values or credentials through MCP. |
| Updates | Server-trusted updates from the configured MIRV server only; TLS, source, size, SHA-256, platform and version checks, atomic install and rollback; no publisher PKI/keys (owner revision 27.12.2026). |
| MirvMon | Remote activation through MirvMon and every MirvMon integration are excluded. MirvMon is only a source-code donor; its runtime, server, agent and APIs are not used. |

### 1.1 Verified MirvMon v0.10.2 donor baseline (sources and CI)

Baseline audited from MirvMon tag `v0.10.2` (commit
`d75d33038e1d6d9f43c79eeb11ec448d367603f1`) without modifying or using
MirvMon. Sources: tag files `docs/agent.md`, `docs/faq.md`,
`docs/releases/v0.5.3.md`, `agent/internal/wininstall/windows_version.go`,
`agent/internal/wininstall/windows_version_test.go`, `agent/go.mod`,
`.github/workflows/ci.yml` and `docker/Dockerfile`.

| Platform class | Supported Windows targets (all x64/amd64) | Artifact | Toolchain and build flags | Source/CI evidence |
|---|---|---|---|---|
| Legacy Windows | Windows 7 SP1; Windows 8; Windows 8.1; Windows Server 2008 R2 SP1; Windows Server 2012; Windows Server 2012 R2 | `mirvmon-agent-windows-legacy-amd64.exe` (`windows-legacy-amd64`) | `golang:1.20.14-bookworm` (Go 1.20.14, pinned by image digest; `agent/go.mod` declares `go 1.20`); `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 GOAMD64=v1`, `-trimpath -buildvcs=false` | `docs/agent.md` supported systems; `docs/faq.md`; `docs/releases/v0.5.3.md`; `docker/Dockerfile` stage `agent-legacy`; `.github/workflows/ci.yml` Go `1.20.14` matrix entry |
| Modern Windows | Windows 10; Windows 11; Windows Server 2016; Windows Server 2019; Windows Server 2022; Windows Server 2025 | `mirvmon-agent-windows-amd64.exe` (`windows-amd64`) | `golang:1.26.6-bookworm` (Go 1.26.6, pinned by image digest); `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 GOAMD64=v1`, `-trimpath -buildvcs=false` | `docs/agent.md` supported systems; `docker/Dockerfile` stage `agent-modern`; `.github/workflows/ci.yml` Go `1.26.6` matrix entry |
| Unsupported | Windows Server 2008 without R2; any 32-bit/x86 Windows; Windows 7 without SP1 | none | — | `windows_version.go` rejects kernel 6.0 and 6.1 without SP1; `windows_version_test.go`; `docs/agent.md`; `docs/faq.md` |

The CI matrix runs both Go versions with `go test ./...`,
`go test -race ./...` and static Windows cross-compilation
(`GOOS=windows GOARCH=amd64 CGO_ENABLED=0`, with `GOAMD64=v1` for the
artifact build). The `agent-legacy` stage is explicitly pinned to Go 1.20.14
because Go 1.20 is the last release line supporting Windows 7/8 and Server
2008 R2/2012; NSIS is installed in CI and the release image for Windows
installer generation. MIRV adopts this as the minimum compatibility baseline,
pins the same Go 1.20.14 legacy toolchain, and uses Go 1.26.12 for modern and
Linux builds (same Go 1.26 line with security patches; the donor baseline was
1.26.6). MIRV CI runs unit/race/vet, `go mod verify`, Go vulnerability scanning
for the agent module with Go 1.26.12, cross-builds all four target artifacts,
and compiles every Windows-tagged test package for both toolchains, including
legacy. The CI does not boot Windows 7/8/8.1 or Server
2008 R2/2012/2012 R2 (or other real target OS) VMs: it verifies
compilation/tests, not runtime behavior. Per TMS #225 these unavailable real
target-OS checks are declared, not confirmed, are not a blocker for the 0.5.0
release decision, and are listed in
[agent-verification.md](agent-verification.md) for post-release owner
practical tests.

## 2. Product boundary and non-overlap

MIRV Agent is an independent product in `agent/` (module
`github.com/mirivlad/MIRV/agent`, binary `mirv-agent`) in this repository.
Source code copied or adapted from MirvMon keeps its MIT notices. MIRV Agent
has no monitoring/metrics/probe/service-management features and no arbitrary
shell execution. The former shared-agent/remote-activation direction is
withdrawn.

| Area | MirvMon donor | MIRV Agent |
|---|---|---|
| Binary/artifacts | `mirvmon-agent`, `mirvmon-agent-*` | `mirv-agent`, `mirv-agent-linux-amd64`, `mirv-agent-linux-arm64`, `mirv-agent-windows-amd64.exe`, mandatory `mirv-agent-windows-legacy-amd64.exe`; DEB/RPM/MSI/EXE installers (including legacy Windows installer) |
| Go module | `github.com/mirivlad/mirvmon/agent` | `github.com/mirivlad/MIRV/agent` |
| Linux paths | `/opt/mirvmon-agent`, `/etc/mirvmon-agent`, `/var/lib/mirvmon-agent`; user/unit `mirvmon-agent` | `/opt/mirv-agent`, `/etc/mirv-agent`, `/var/lib/mirv-agent`; user/group `mirv-agent`; `mirv-agent.service`, `mirv-agent-update.path/.service`, SysV fallback; package `mirv-agent` |
| Windows paths | `%ProgramFiles%\MirvMon\Agent`, `%ProgramData%\MirvMon\Agent`, service `MirvMonAgent` | `%ProgramFiles%\MIRV\Agent`, `%ProgramData%\MIRV\Agent`, service `MirvAgent`, product `MIRV Agent` |
| Config/state | `config.json`, snapshot store/lastCollection/delivery/health/update-state | `config.json` (`server_url`, enrollment context, `agent_id`, credential, `queue_path`, schedule cache, `verify_tls`, `enabled`, log level); local state holds the single actual snapshot (`queue.json`), `last-collection.json`, `snapshot-delivery.json` (confirmed delivery keyed by sample_id and digest), health/update state; no monitor/probe fields |
| Network | outbound HTTPS only | outbound HTTPS only; no local listeners/inbound ports; loopback HTTP only for explicit development |
| API | `/api/v1/agent/*`, `/agent/*`, `/api/v1/management/*`, `/mcp`, `/oauth/*` | `/api/v1/mirv-agent/*`, `/api/v1/agents/*`, `/api/v1/mirv-agent/artifacts/*`; never reuse `/mcp`, `/oauth/*`, `/.well-known/*` for agent auth |

Joint installation with MirvMon must be verified as a separate test: disjoint
binaries, packages, services, directories, users, keys, ports and API
routes; neither product depends on the other.

## 3. HTTP conventions

All routes use the configured exact public origin over HTTPS (loopback HTTP
only in development). JSON requests use `Content-Type: application/json`,
strict decoding (unknown fields rejected where the contract says strict),
and fixed body limits. Responses are `Cache-Control: no-store`,
`X-Content-Type-Options: nosniff`. Errors are `{"error":"code"}` with HTTP
400/401/403/404/409/410/413/422/429/503 as applicable; successful mutations
return the resulting object/version and an idempotent replay returns the
original result.

Pagination is `offset` (page size 100, maximum offset 100000). Lists filter
by scope **before** pagination. Browser admin calls require the existing
session cookie, exact `Origin` and `X-MIRV-CSRF: 1`; mutations require
`request_key` (pattern `[A-Za-z0-9_.:-]{1,128}`) and expected `version` where
a record version exists. Reusing a request key with another payload is a
409 conflict. Agent Bearer calls never accept cookies, CSRF headers,
integration tokens or OAuth tokens.

All list endpoints omit inaccessible organizations by default; the default
module filter is all accessible organizations. No global organization
selector exists: each module filters locally and creation dialogs select the
organization explicitly.

## 4. Agent API — `/api/v1/mirv-agent/*`

Authentication is `Authorization: Bearer mirva_<base64url-256-bit>` using an
individual agent credential. The server stores only SHA-256 of the secret;
lookup is by digest. The agent API accepts only this header on this prefix.
For all endpoints below, an archived organization returns `403
organization_archived`, a revoked/unknown agent or credential returns `401`,
and a credential belonging to another agent/organization is `404` (never
revealed).

### 4.1 Enrollment

`POST /api/v1/mirv-agent/enroll` (no Bearer credential; rate limited by IP
and registration-key digest; TLS required).

Request (strict JSON, <= 16 KiB):
```json
{
  "schema_version": 1,
  "registration_key": "mirvk_...",
  "binding": {
    "org_id": "uuid or omitted for org key",
    "department_id": "uuid or null",
    "location_id": "uuid or null"
  },
  "hostname": "backup-01",
  "os": "windows-server-2022",
  "arch": "amd64",
  "agent_version": "1.0.0",
  "capabilities": ["snapshot_v1", "offline_collect", "self_update_v1"],
  "nonce": "base64url 128-bit random"
}
```
Validation: key exists, is active, not expired/revoked, use limit not
exhausted, scope matches binding (org key cannot target another org; instance
key requires an active target org), optional department/location belong to
that organization and directory kind, and rate limits pass. A successful
response `201`:
```json
{
  "agent_id": "uuid",
  "org_id": "uuid",
  "credential": "mirva_...",
  "credential_id": "uuid",
  "config_revision": 1,
  "server_time": "2026-12-19T10:00:00Z",
  "schedule": { "scope_type": "global", "kind": "time", "time_of_day": "03:00", "timezone": "UTC", "jitter_seconds": 300 },
  "limits": { "poll_seconds": 60, "snapshot_bytes": 4194304, "result_bytes": 65536 },
  "capabilities": ["snapshot_v1", "offline_collect", "self_update_v1"]
}
```
The credential is shown/returned only here and stored by the agent with
owner-only ACL; enrollment bootstrap parameters are deleted after success.
The server stores the key digest, increments use count, records agent
registration/history and audit, and queues an immediate primary `inventory`
request with reason `enroll`. Repeating enroll with the same key creates a
new agent and is controlled by key limits/rate limit/audit; an agent cannot
enroll a second credential without rotation.

**Keyless mode (default on 0.5.2).** An install package or bootstrap without
`registration_key` contains only `server_url`, `os` and `arch` (no binding).
The agent generates a persistent Ed25519 identity stored in protected local
`identity.json` (seed/private key, mode `0600`/Windows secret ACL). Each
registration attempt first requests a short-lived (120 s), single-use server
challenge for its public key and the server origin:
```http
POST /api/v1/mirv-agent/enroll/challenge
Content-Type: application/json

{"schema_version":1,"identity":{"algorithm":"ed25519","public_key":"base64url raw 32-byte key"}}
```
Response `200` `{"challenge":"base64url raw 32-byte random","expires_at":"RFC3339"}`.
The challenge is stored only as a hash with its identity digest, origin and
expiry. The supplied public key must use the canonical Ed25519 encoding and
must not be a small-order/identity point: non-canonical encodings and
small-order/identity points are rejected
with `400 invalid_input` at challenge and enrollment before signature
verification. Challenge creation is rate-limited by client IP (240 challenges
per 60 seconds per client), never by the supplied public key. The client IP is
the direct TCP peer (`RemoteAddr`) by default and forwarding headers are
ignored. When `MIRV_TRUSTED_PROXIES` explicitly lists trusted reverse-proxy
IPs/CIDRs, only a TCP peer in that list may supply `X-Forwarded-For`; the
server walks it right-to-left through trusted hops and accepts the first
untrusted valid address. Missing, malformed or fully trusted chains safely
fall back to the TCP peer, and `X-Real-IP`/`Forwarded` are always ignored.
Several agents behind one NAT or trusted proxy therefore keep independent
client buckets, while unauthenticated challenge floods stay bounded. The
agent then sends:
```json
{
  "schema_version": 1,
  "binding": {"org_id": null, "department_id": null, "location_id": null},
  "hostname": "backup-01", "os": "linux", "arch": "amd64",
  "agent_version": "0.5.2",
  "capabilities": ["snapshot_v1", "offline_collect", "self_update_v1"],
  "nonce": "base64url 128-bit random",
  "challenge": "the server challenge token",
  "identity": {
    "algorithm": "ed25519",
    "public_key": "base64url raw 32-byte public key",
    "signature": "base64url raw 64-byte signature"
  }
}
```
The signature covers `mirv-agent-enroll-v2|` followed by length-prefixed
`origin`, `challenge`, `nonce`, `hostname`, `os`, `arch`, `agent_version`,
`public_key`, the capability count and each capability string. This binds
proof of possession to the server origin, fresh challenge and every
significant request field including capabilities. Invalid signatures,
failed keyless request checks and expired/replayed/foreign challenges are
bounded by a per-peer invalid-attempt IP bucket (60 attempts per 15 minutes)
and return `401 invalid_enrollment_signature` or `401
invalid_enrollment_challenge` (or `429 rate_limited` once that IP bucket is
exceeded) without changing enrollment or credential state, consuming the
challenge or touching any identity quota. Only after Ed25519 verification
does the server validate the fresh, unused, identity/origin-bound challenge,
apply the per-identity enrollment limit (240 valid signed attempts per 15
minutes) and consume the challenge in the same SQL transaction as
enrollment/credential issuance. Replay therefore consumes no identity quota.
A valid signed request from the same peer is not blocked by the invalid
signature IP bucket. A new challenge may be requested after a lost response;
approved identities reuse
the same `agent_id` and receive a replacement credential (the previous one is
revoked), without creating duplicate agents or rows. Response `202`
`{"status":"pending","retry_after":30}` means the registration is waiting;
the agent stores protected `pending-enrollment.json`, runs the pending
enrollment loop with the same identity (no config/credential/data access
until approval) and coalesces repeated polls. A temporary `429 rate_limited`
on challenge or enrollment (including later polls) is also preserved as
pending state with `retry_at` derived from `Retry-After` (1 s to 5 min
bounds; malformed/missing values default to 30 s); the bootstrap is consumed,
the existing service starts/enables and retries after that delay, and the
stored delay survives service restart. Terminal `403 enrollment_rejected`
and invalid configuration responses remain immediate errors, not deferred
retries. Approved/rejected decisions are permanent; rejected identities
return `403 enrollment_rejected` on every new challenge and are never
revived. Pending entries without activity for 24
hours (`last_request_at`) are cleaned in bounded batches by the hourly worker
and on queue/registration access, freeing the atomic 500-entry pending queue
cap; an expired identity can register again as a new pending entry.
Rate-limit IP keys use the direct TCP peer (`RemoteAddr`) unless that peer is
explicitly listed in `MIRV_TRUSTED_PROXIES` (comma-separated IPs/CIDRs,
strictly validated at startup; empty by default). Only then is
`X-Forwarded-For` parsed right-to-left through trusted hops; malformed or
missing chains fall back to the peer, and other forwarding headers are always
ignored. Keep the app port blocked from direct access (Compose defaults to
loopback) and configure the exact proxy address/CIDR; see
`docs/deployment.md` for Nginx, Compose and Portainer examples.

Administrators list `/api/v1/agents/enrollments` with offset pagination (100
per page), choose an organization and approve or reject; approval creates the
agent and the immediate `enroll` inventory request in that organization. The
next signed poll returns `201` with an individual credential (same response
shape as key mode) and `config.json`. Key enrollment behaviour above is
unchanged for optional automatic mode; keys are bootstrap-only and never
needed after the first config is written.

### 4.2 Configuration and request poll

`GET /api/v1/mirv-agent/config` (Bearer). Default poll 60 seconds with
agent-side jitter (0–15%) and backoff; the agent sends its current
version/capabilities in `User-Agent: mirv-agent/<version>` and optional query
`?since=<config_revision>` (response may be `304` when the revision is
unchanged and no request is active). Timeout is bounded; response <= 256 KiB.

Response `200`:
```json
{
  "config_revision": 4,
  "server_time": "2026-12-19T10:01:00Z",
  "schedule": { "scope_type": "org", "kind": "cron", "cron": "0 3 * * *", "timezone": "Europe/Moscow", "jitter_seconds": 300 },
  "requests": [
    {
      "request_id": "uuid",
      "kind": "inventory",
      "reason": "manual",
      "payload": {}
    }
  ],
  "limits": { "poll_seconds": 60, "snapshot_bytes": 4194304, "result_bytes": 65536 }
}
```
The schedule is the resolved effective schedule cached locally as fallback.
`requests` contains only this agent's eligible work: pending requests whose
`scheduled_for` is unset or due, plus running requests re-returned until a
result is reported. A pending request becomes `running` when delivered and
stays active until the agent reports a terminal result; there is no lease,
renewal, expiry, acknowledgement or redelivery token. `update` payloads carry
only the manifest fields, never an arbitrary URL. The agent enforces
the negotiated limits locally: uploads are bounded by
`min(snapshot_bytes, 4 MiB)` and request results by
`min(result_bytes, 64 KiB)`. A stored snapshot that exceeds a newly
negotiated smaller limit is rejected locally, and an oversized request result
is reported as failed `result_too_large` before upload. Legacy local
configuration files containing the removed `queue_limit` field are accepted
on load, ignored, and never written again; all other unknown fields remain
rejected.

### 4.3 Request lifecycle and coalescing

States: `pending -> running -> succeeded|failed|canceled`. Pending and
running are active; succeeded, failed and canceled are terminal. The server
permits only forward transitions; invalid transitions return 409 (`M0014`).

At most one pending request exists per agent and kind: creating a newer
pending request cancels older pending requests for that agent and kind with
event reason `coalesced`. Running requests are never replaced or canceled by
coalescing. Request kinds are fixed and validated (`inventory`, `config`,
`diagnostics`, `update`); there is no arbitrary shell, path, environment or
flag. An update request is rejected while another update is running and
requires an active artifact catalog entry for the agent's os/arch and
capability `self_update_v1`. At most 50 pending/running requests are allowed
per agent.
Manual and bulk creates are idempotent by `request_key`.

The agent executes delivered requests sequentially and reports one terminal
result per request through:
- `POST /api/v1/mirv-agent/requests/{request_id}/result` — `{state:
  succeeded|failed|canceled, result?: object|null, error_code?,
  error_message?}`. Result <= 64 KiB; error code is a bounded lowercase
  identifier and error message is bounded/redacted. A result is accepted only
  while the request is `running`. Retrying the same terminal result returns
  `200 {request_id, state, replayed: true}`; a different result returns 409.
  A server-canceled request remains `canceled` and ignores a late agent result
  as an idempotent replay. Successful result payloads per kind:
  - `inventory`: `{sample_id, snapshot_status: accepted|duplicate}`, where
    `sample_id` is the fresh collection's identifier. Repeating an inventory
    request, even with the same request UUID, always collects current state
    again and uploads a new snapshot with a new `sample_id`; execution results
    are never cached. The server evaluates each uploaded snapshot and stores
    only material configuration changes (section 4.4); an unchanged state is
    accepted without creating a historical row. Delivery idempotency by
    `sample_id` remains only for retries of the same actual snapshot delivery.
  - `config`: `{config_revision}`;
  - `diagnostics`: only the fixed safe fields of section 4.6;
  - `update`: `{version, outcome: succeeded|rolled_back|failed, detail_code?}`,
    where `version` is the actually running agent version, not merely the
    requested target. If the actual version is already the target version,
    the agent does not reinstall and reports `succeeded/already_installed`
    with the actual version. Otherwise a successful apply persists
    `awaiting_restart` and sends no terminal result while the request remains
    active for a later poll; no success is reported from the local state file
    alone or from command/lease expiry. Startup reconciliation verifies the
    actually running version, artifact and binary SHA-256, confirming
    `succeeded` only on a match and recording `failed/restart_mismatch`,
    `failed/artifact_mismatch` or `failed/binary_mismatch` otherwise, and
    reports the actual version. The reconciled result is reported on the next
    regular API cycle; repeating the update request reports the reconciled
    state without re-applying. The server compares the reported actual version
    with the request's target version and accepts success only when the
    outcome is `succeeded` and the versions match; a mismatch or non-succeeded
    outcome is stored as terminal `failed` (`version_mismatch`, or the
    reported detail code) regardless of a formal `succeeded` state. A retry
    requires a fresh request; the server never schedules an infinite automatic
    retry loop.

Request payloads are fixed and validated: `inventory` reason
`enroll|schedule|manual|bulk`; `config` empty; `diagnostics` fixed checks
`version|config_hash|server_reachable|queue_size|last_errors`; `update`
manifest fields `version`, `artifact`, `os`, `arch`, `sha256`, `size`,
`min_version`.

### 4.4 Snapshot upload

`POST /api/v1/mirv-agent/snapshots` (Bearer, `Content-Type:
application/json`; optional `Content-Encoding: gzip`; canonical JSON <= 4 MiB
uncompressed, gzip <= 8 MiB compressed). The body is a v1 snapshot described
in section 7 and must have `source: "agent"` and the authenticated
`agent_id` (server rejects a mismatched id). The server validates JSON Schema
strictly, checks size/collector limits and redaction, stores compressed
payload plus summary, and records observations/matches/discrepancies in one
transaction.

Snapshot history contains only changed inventory states (owner decision
25.12). The first snapshot is always stored. Each subsequent successful agent
inventory is compared with the latest stored state after path-scoped
normalization of delivery metadata and truly service-level volatile fields:
root `schema_version`, `sample_id`, `source`, `agent_id`, `collected_at`,
`agent_version`, `collector_version`, `warnings` and `errors`;
`sections.system.boot_time`; `sections.nics[].ips` (observed IP addresses,
per the owner decision; a separate current-IP request remains deferred),
virtual/container NICs and `sections.cpu.sockets[].frequency_mhz` (the
collector prefers stable maximum frequency, and frequency scaling must not
create false changes); and `sections.peripherals[].connected`. Unordered component/package collections
are sorted and null/absent values are normalized. Exclusions are limited to
those schema paths: significant OS/software installation dates
(`installed_at`) and other hardware/software facts and unknown fields remain
part of the state. Real changes alter the canonical state hash and store a
new snapshot; A -> B -> A stores three states.

An unchanged snapshot updates the agent's `last_inventory_at`, returns
accepted delivery (`changed:false`) and creates no historical snapshot row or
observations; observations are not reprocessed. To keep delivery idempotent
and detect conflicts without storing full unchanged snapshots, the server
records a compact receipt in the existing `agent_requests` ledger
(`actor_type='agent'`, `operation='agent.snapshot'`, `request_key` equal to
the sample UUID, `fingerprint` equal to `content_sha256`, and small receipt
metadata without payload). Replaying an accepted unchanged `sample_id` after
later configuration changes returns `duplicate` and never creates a
historical row; replaying any accepted `sample_id` with different content
returns `409 snapshot_conflict`. Compact receipts are permanent for the agent
record lifetime (the 30-day request-ledger cleanup skips them; organization
purge tombstones them like other request tombstones), and the receipt endpoint
finds them after checking stored snapshots. Offline imports keep their
explicit import semantics.

Accepted changed snapshots run one observation/matching transaction after
storage. System observations have a stable per-agent identity; component
observations use a strong serial/UUID/EDID identity, a stable asset-tag
identity, or a bounded natural key (component/locator/socket/connector/model/
PCI/MAC/EDID facts). Reused observations update facts/identifiers/last-seen
while preserving the first snapshot and manual decisions; type-specific
normalization canonicalizes UUIDs (braces/case/hyphenless form), valid MACs
(12/16 hex digits with `:`/`-`/`.` separators, lowercase canonical pairs;
malformed values are rejected), EDID `sha256:` hashes, and serials (trim/case/whitespace,
preserving punctuation to avoid false matches such as `AB-CD` vs `ABCD`).
Placeholder values (`To be filled by O.E.M.`, `Default string`, zero/F
UUID/MAC, `None`, etc.) are dropped. Matching uses strong identifiers only
(SMBIOS UUID, system/board/chassis/component serials, disk/DIMM/GPU/monitor/
EDID strong facts) against standalone active Inventory cards using the same
normalized manufacturer and component-type scope as Inventory uniqueness 049
(known foreign types/manufacturers never match; missing discriminators are
uncertain and require manual resolution instead of false strong matches); components
already installed in another host are not auto-reused, preventing cross-host
false associations. MAC, machine-id, hostname, IP and asset tags remain weak
candidates that require a manual decision. One strong candidate links
automatically; duplicate strong identifiers are `ambiguous`, different strong
identifiers pointing to different cards are `conflict`; neither auto-links or
merges. Component appearance/disappearance and material fact changes create
discrepancy history without touching Inventory; partial collection (errors/
collector warnings) is not treated as deletion. Manual `ignore` and `unlink`
decisions persist across later changed snapshots until explicitly changed.
Identical components without unique identifiers retain multiplicity as distinct
observations (stable across repeated delivery and reordered input), rather than
collapsing two disks/modules/sticks into one. Matching is type-compatible:
system observations match only host cards (`server`/`pc`/`network`/`peripheral`)
and component observations match component cards. Automatic matching stays on
standalone active cards; existing standalone component cards or children of
another PC are never moved automatically. Accepting a PC reuses only a unique
active component already attached to that target host; an existing standalone
component, a component of another PC or multiple matching children produces an
explicit `conflict`/`ambiguous` observation with candidates for manual decision
and no duplicate or moved Inventory card. Manual host rebinding keeps existing
Inventory property in place, flags affected component observations as conflict
and records an open accounting discrepancy with the previous/new host IDs.
Confirming a stock suggestion also verifies that the system observation is
still actively bound to the suggested target PC at the component observation's
snapshot; rebinding or unlinking makes it stale without stock movement.

Policy auto-create is off by default and applies only to unmatched system
observations with non-placeholder strong identifiers; it rechecks strong
matches under the agent advisory lock and creates only `unrecorded` Inventory
cards transactionally. Accepting a discovered PC into accounting (manual
`create_asset`/`link_existing` or explicit auto-create policy) also creates
its currently observed accounting components directly attached to that PC
through the Inventory module's primary-inventory transaction. Host kind is
`pc` by default (`server` only when the observed OS name indicates a server),
not `server` for every PC. Components are Inventory `component` cards with
`origin='primary_inventory'`, attached through the existing composition
tables/triggers/history, with `origin='primary_inventory'` history events;
no stock receipt/consumption, stock item/lot or warehouse balance is required
or fabricated. Repeated inventory, unchanged delivery or OS reinstall with
the same hardware identities reuses the host/components and creates no
duplicates; later composition changes are discrepancies for review rather
than automatic write-offs, moves or new/removed component cards. Automatic
policy operations use a system actor (`actor_type='system'`, null actor id)
in Inventory history, `mirv.audit_events`/agent audit and action events without
fabricating a user session;
manual acceptance attributes the real user. Stock suggestions are emitted only
for unmatched components for which exactly one active positive-balance piece
stock item matches the observed model/name/part number by normalized text (no
arbitrary fallback, no system suggestions). Any new snapshot or manual match
stales previous suggestions; confirmation rechecks observation/serial/facts,
stock item state/balance/name match and host availability, marks stale and
rejects with conflict if changed, otherwise calls the existing Inventory
lifecycle `extract` transaction (FIFO/selected lot, optional host attach) with
request key/version and idempotent replay. Incomplete snapshots
(`summary.errors` non-empty or `collector.%` warnings, same criterion as
discrepancy diff) never prove absence: reconciliation creates no
`remove_component`, preserves existing proposals, and confirm of a removal
proposal refuses on an incomplete current snapshot until a complete snapshot
recalculates it. Ignored/unlinked observed components still count as present
when checking removal. Known-PC reconciliation matches explicit manual links
first, then unique strong IDs, then remaining serial-less observations to
remaining host children by normalized `primary_component_payload` name/locator,
tracks occupied asset IDs and compares identical multiplicity groups (equal
counts produce no accept/remove and no arbitrary individual links; only net
surplus/deficit is proposed; acceptance confirmation enforces occupancy and
creates a truly additional serial-less card instead of reusing an accounted
child). A confirmed manual link takes precedence over automatic candidates,
is preserved across snapshots, yields install/move proposals for the selected
asset when its parent differs, and becomes explicit conflict if the selected
asset or identifiers become invalid.

Migration 043 backfills existing pre-release `snapshots.state_sha256` with
`content_sha256` instead of reparsing stored payloads. An upgraded
pre-release database may therefore store one extra snapshot on its first
post-upgrade collection; subsequent comparisons use the normalized state
hash. Fresh databases and normal post-upgrade comparisons are unaffected.

Responses:
- `201 {"sample_id":"uuid","status":"accepted","changed":true|false,"received_at":"..."}`
  for a new material state (`changed:true`) or the first unchanged accepted
  state (`changed:false`, `snapshot_id` points to the latest stored snapshot);
  both confirm delivery with the matching `sample_id`;
- `200 {"sample_id":"uuid","status":"duplicate","changed":false,"received_at":"..."}`
  for replay of the same agent/org/sample_id with identical `content_sha256`,
  whether the original acceptance was stored as a changed snapshot or as a
  compact unchanged receipt;
- `409` for the same sample_id with different content hash;
- `413` for size limits, `422` for schema/redaction/limit errors, `403/401`
  for archived org or invalid credential.

Snapshot history and compact delivery receipts are permanent for the lifetime
of the agent record, including after archiving; there is no time-based
snapshot retention or cleanup. Organizations remain deletable only through
the explicit archive/purge flow in ADR 0014.

The upload receipt confirms delivery only when its `sample_id` equals the
sample metadata parsed from the request body (case-insensitive UUID match).
A receipt with a foreign or malformed `sample_id` is an unconfirmed delivery:
`UploadSnapshot` returns a retryable `invalid_server_response` error, the agent
keeps the snapshot pending with the same `sample_id`, and it never records the
snapshot as delivered. `accepted` and `duplicate` with the matching UUID both
confirm delivery.

`GET /api/v1/mirv-agent/snapshots/{sample_id}` returns only this agent's
receipt/status metadata, never another agent's snapshot or observation. It
serves stored snapshots and compact unchanged-delivery receipts; the latter
confirm `accepted` delivery metadata without a stored payload.

### 4.5 Updates download

`GET /api/v1/mirv-agent/updates/{request_id}/{artifact}` (Bearer). The server
checks that `request_id` is an active `update` request (`pending` or
`running`) for this agent, artifact/version matches the embedded unsigned
catalog entry, size <= 128 MiB and serves the immutable artifact bytes with
`Content-Length`, `ETag`/`sha256` and `Cache-Control: no-store`. The agent
downloads only from the configured server over verified TLS, verifies
SHA-256/size, platform/artifact and version/min_version before installation.
There is no publisher signature, embedded key or MirvMon update endpoint.

### 4.6 Diagnostics and health

`POST /api/v1/mirv-agent/diagnostics` (Bearer) accepts the fixed safe report
`{agent_version, config_hash, server_reachable, queue_size, last_errors:
[{at, code, message_redacted}]}` and returns `202`. It never accepts files,
environment dumps, command lines, credentials or arbitrary script output.
`queue_size` is the number of locally stored snapshots (0 or 1: the single
actual snapshot, or none after a permanent rejection). Local `health.json`
contains only state/version/queue counts (0 or 1)/last error code; it contains
no credential, no secret-bearing URL and no tokens. The agent
does not expose a local listener.

## 5. Admin API — `/api/v1/agents/*`

Session cookie + exact Origin + `X-MIRV-CSRF: 1`; organization membership is
checked on every call; roles owner/admin/editor write and viewer read.
Instance oldest role/instance-admin rules apply only to instance registration
keys and global schedules; instance administration grants no organization
asset/agent access. Every mutation checks `request_key`, versions where
present, records audit/history and is transactional. Lists use local
organization filter default all accessible organizations.

### 5.1 Agents

- `GET /api/v1/agents?org_id=&status=&os=&group_id=&q=&offset=` — visible
  agents; each row: id, org_id/org_name, hostname, group, status
  `online|degraded|offline|never_seen`, agent_version, os, arch,
  last_seen_at, last_inventory_at, next_inventory_at, queue_size
  (locally stored snapshot count, 0 or 1), version.
  Status thresholds derive from poll interval (online <= 2 intervals,
  degraded <= 10, else offline; never enrolled/seen = never_seen).
- `GET /api/v1/agents/{id}` — detail, capabilities, last/next inventory,
  effective schedule with source scope, pending/running requests, latest
  snapshot summary, update/version history and role.
- `GET /api/v1/agents/{id}/history?offset=` — agent/request/version/snapshot
  history (bounded/redacted).
- `GET /api/v1/agents/{id}/snapshots?offset=` and
  `GET /api/v1/agents/{id}/snapshots/{sample_id}` — authorized summaries and
  schema-validated payload view (compressed storage is decompressed on read;
  ACL enforced server-side). The list is the permanent changed-state history
  for the agent; `last_inventory_at` updates on every successful inventory
  even when no new historical snapshot is stored. Raw snapshot list,
  section/JSON viewing and JSON download are available independently of
  Inventory matching, candidates or asset binding; warnings/errors and
  redaction come from the validated v1 payload.
- `POST /api/v1/agents/{id}/requests` — create one fixed request
  (`inventory|config|diagnostics|update`) with `request_key`; `update`
  requires a matching active artifact catalog entry for the agent's os/arch
  and active capability `self_update_v1`, and is rejected while another update
  is running.
- `POST /api/v1/agents/{id}/revoke` — revoke active credentials and block
  agent API (`request_key`); `POST /api/v1/agents/{id}/rotate-credential` —
  issue a new individual credential (returned once) with optional bounded
  overlap (`overlap_seconds` 0–86400); `POST /api/v1/agents/{id}/archive` and
  `/restore` — archive/restore registration (archive stops API; restore does
  not resurrect revoked credentials). Re-enrolling an organization change is
  a new agent; no in-place org move exists.
- `DELETE /api/v1/agents/{id}` is not exposed: archive/revoke is default;
  permanent removal follows organization purge or an explicit administrator
  cleanup with request key, audit and no cascade into Inventory assets.
- `GET /api/v1/agents/overview` — counts by status/version and recent
  problems for the UI; ACL-filtered before aggregation.

### 5.2 Registration keys

- `GET /api/v1/agents/registration-keys?org_id=&scope=&state=&offset=` —
  metadata only: id, scope `instance|org`, org, label, binding
  department/location labels, expires_at, max_uses, used_count,
  last_used_at, revoked_at, created_by/at. Never returns secret/digest.
- `POST /api/v1/agents/registration-keys` — `{scope:"org"|"instance",
  org_id?, label, binding:{department_id?,location_id?}, expires_at?,
  max_uses?}` with `request_key`. Org keys require owner/admin of that org;
  instance keys require instance admin and, if org binding is omitted, the
  enroll request must supply an active org. Response includes metadata,
  `secret` (`mirvk_...`) **once**, and `install_commands` generated with the
  server URL and this secret for shell/DEB/RPM/PowerShell/MSI/EXE; the secret
  is not persisted or retrievable again.
- `GET /api/v1/agents/registration-keys/{id}` — metadata only.
- `POST /api/v1/agents/registration-keys/{id}/revoke` — set `revoked_at`,
  audit; immediate block of new enrollments; existing agent credentials are
  unaffected until separately revoked/archived.

### 5.3 Groups, schedules and policies

- `GET/POST /api/v1/agents/groups` and `GET /api/v1/agents/groups/{id}` —
  organization-scoped agent group (name, description, version); members must
  be same-org agents. v1 allows at most one group per agent. Write endpoints
  use `request_key`/`version` and audit.
- `GET /api/v1/agents/schedules?org_id=&scope_type=&scope_id=&offset=` —
  rules visible in accessible organizations including global defaults
  readable to all. Rule fields: id, scope_type `global|org|group|agent`,
  scope_id, org_id, kind `interval|time|cron`, `interval_seconds` or
  `time_of_day` or 5-field `cron`, `timezone` IANA, `jitter_seconds`
  0..3600, `enabled`, version, created/updated. Scope identity is unambiguous:
  global has `scope_id = NULL` and `org_id = NULL`; org has
  `scope_id = org_id` (the target organization); group has
  `scope_id = group_id` and the group's org; agent has
  `scope_id = agent_id` and the agent's org.
- `POST /api/v1/agents/schedules` (create) and
  `POST /api/v1/agents/schedules/{id}/write` (`action: update|delete`;
  version required) — one rule per scope target (`UNIQUE NULLS NOT DISTINCT
  (scope_type, scope_id)`), global requires instance admin; org requires
  owner/admin; group/agent requires owner/admin/editor of the agent/group's
  organization. Effective resolution: individual > group > org > global; a
  disabled rule is a deliberate override suppressing scheduled runs, removal
  restores inheritance. Initial default: global `time` 03:00 UTC,
  `jitter_seconds: 300`, enabled. Enrollment always queues the immediate
  first inventory regardless of schedule. Cron is validated (5 fields,
  minute/hour/day-of-month/month/day-of-week) and evaluated in the rule
  timezone. Classic cron semantics apply: a field beginning with `*` is
  unrestricted; when both day-of-month and day-of-week are restricted the
  day matches if either matches (DOM OR DOW), otherwise both must match.
  Sunday accepts both `0` and `7`, including ranges/steps. Cron search scans
  up to ten years (3660 days), so rare dates such as Feb 29 across the skipped
  century leap year 2100 (2096-2104) are found without misses or duplicates.
  Go and PostgreSQL share DST semantics: nonexistent local times in a spring
  gap are skipped, and repeated local times in a fall overlap produce both UTC
  instants in ascending order (deduplicated). `time` schedules use the same
  resolution. Go and PostgreSQL share one deterministic jitter function:
  MD5 of lowercase `agentID|scheduleID|scopeType|scopeID|UTC timestamp` with
  fixed microsecond precision (`YYYY-MM-DDTHH:MM:SS.ffffffZ`), first four
  bytes big-endian modulo `jitter_seconds + 1`, yielding seconds in
  `[0, jitter_seconds]`. The scheduler folds that jitter into the request's
  `scheduled_for` and creates at most one future scheduled `inventory`
  request per effective rule and agent (strictly after `p_now`) when no
  scheduled inventory request for that rule is active (`pending` or
  `running`) and no pending manual/bulk inventory request exists. Active
  requests are never replaced or canceled by coalescing; missed old
  occurrences are skipped without stopping future ones, so offline agents
  and short intervals cannot accumulate overdue requests or duplicate
  materialization after restart. A future scheduled request that is already
  pending prevents duplicate future inserts.
  Under the same scheduler lock, an effective schedule change (rule update,
  disable, removal or inheritance switch) cancels only pending scheduled
  inventory requests from the outdated rule and appends a `request_events`
  record with `details.reason = schedule_changed`. Running scheduled
  requests are never canceled; they continue to block new scheduled
  materialization until they reach a terminal state. Manual and bulk
  requests are untouched and pending manual/bulk inventory prevents
  scheduled pile-up. Materialization is set-based under the scheduler
  advisory lock, with index-backed per-schedule state checks and shared
  resolution of fleet-wide time/cron candidates; a 10k-agent tick completes
  within the worker's 10s timeout instead of rolling back and starving the
  fleet. Insertion is under the scheduler advisory lock with unique
  `(agent_id, schedule_id, scheduled_for)` and deterministic jitter. There is
  no request expiry or delivery lease.
- `GET/PUT /api/v1/agents/policies/{org_id}` — `{auto_create_unrecorded:
  false|true, retention_days: 365}` defaults `false` and `365`; owner/admin
  write, version/request key/audit. `retention_days` accepts an integer from
  1 to 3650 for API/DB compatibility, but per the owner decision 25.12 it no
  longer deletes snapshot history (history is permanent for the agent record
  lifetime); the field is not exposed in the production UI.

### 5.4 Addressed requests

Requests are server-addressed rows; there is no lease, expiry or retry
attempt state. Admin/MCP lists and detail include `id`/`request_id`, org_id,
agent_id, kind, reason, payload, state `pending|running|succeeded|failed|canceled`,
requested_by, batch_id, schedule_id, scheduled_for, result, error_code,
error_message, timestamps and version.

- `GET /api/v1/agents/requests?org_id=&agent_id=&state=&kind=&offset=` —
  ACL-filtered request history with result and transition metadata.
- `POST /api/v1/agents/{id}/requests` or
  `POST /api/v1/agents/requests` (`agent_id` in body) — one request for an
  agent with `{kind, reason?: manual|bulk, payload?, request_key}`. A newer
  pending request for the same agent/kind cancels older pending ones.
- `POST /api/v1/agents/requests/bulk` — `{org_id, agent_ids[], kind,
  reason:"bulk", payload?, jitter_seconds?, request_key}`; validates all
  agents in the same org/permission scope (up to 100), creates requests
  atomically with a batch id, applies optional deterministic jitter to
  `scheduled_for`, rate/queue limits and audit; returns `{batch_id,
  requests:[...]}`. Only `inventory`, `config` and `diagnostics` are allowed
  in bulk.
- `POST /api/v1/agents/requests/{id}/cancel` — `{request_key}`; allowed in
  pending/running, transitions to canceled and appends a `request_events`
  history entry; the agent sees cancellation instead of starting work.
- `POST /api/v1/agents/requests/cancel-bulk` — `{ids[], request_key}`;
  exact IDs in one organization, 1..100, transactional and audited.
- `GET /api/v1/agents/requests/{id}` — detail with transition history from
  `request_events`; no secret values.

### 5.5 Discovered devices, discrepancies, stock suggestions

- `GET /api/v1/agents/discovered?org_id=&match_state=&q=&offset=` — normalized
  observed systems/components; default candidates include unmatched and
  ambiguous records; row: observation id, source agent/offline import,
  hostname, strong identifiers summary, match state, candidate asset IDs
  (only if accessible), last seen. Reused observations keep first/last seen
  and current `last_snapshot_id`.
- `GET /api/v1/agents/discovered/{id}` — identifiers with strength
  `strong|weak`, normalized facts, source snapshot metadata, candidate
  matches, discrepancies, stock suggestions and composition reconciliation
  suggestions.
- `POST /api/v1/agents/discovered/{id}/match` — `{action:
  "link_existing"|"create_asset"|"ignore"|"unlink", asset_id?,
  request_key, version}`. `link_existing` requires an accessible active asset
  in the same organization; `create_asset` creates an `unrecorded` PC/server
  card (kind inferred, default `pc`) only when explicitly requested and rejects
  if active strong candidates already exist; both perform primary-inventory
  adoption of observed components (origin `primary_inventory`, directly
  attached, no stock movements) when the system was not yet adopted; `ignore`
  and `unlink` persist as manual decisions across changed snapshots and never
  delete an asset. Policy auto-create does the same host+component primary
  adoption transactionally under advisory lock with strong-id recheck and
  system audit. All decisions preserve history and audit; ambiguous/conflicting
  strong identifiers are never auto-merged.
- `GET /api/v1/agents/discrepancies?org_id=&status=&offset=` and
  `POST /api/v1/agents/discrepancies/{id}/resolve` (`request_key`, version,
  `action: acknowledge|ignore|open`) — missing/added/changed observations,
  accounting mismatches; resolving records history, never disposes, moves or
  writes off Inventory.
- `GET /api/v1/agents/stock-suggestions?org_id=&status=&offset=` and
  `POST /api/v1/agents/stock-suggestions/{id}/resolve` (`request_key`,
  version, `action: confirm|reject`) — suggestions only for unmatched
  components with exactly one reasoned active positive piece stock match
  (normalized observed model/name/part number equals stock item name), no
  arbitrary fallback; old suggestions become `stale` on new snapshots/manual
  decisions and confirmation rechecks observation/serial/facts/stock/host,
  returning conflict for stale/changed ones without stock movement. Confirm
  reuses the existing Inventory lifecycle `extract` transaction with
  version/request key, links the created component card to the observation
  (and host when a matched device exists), and is idempotent on replay; no
  automatic stock movement or allocation happens without confirmation.
- `GET /api/v1/agents/inventory-suggestions?org_id=&status=&offset=` and
  `POST /api/v1/agents/inventory-suggestions/{id}/resolve` (`request_key`,
  version, `action: confirm|reject`) — persisted reconciliation proposals for
  observed composition (`install_asset`, `move_component`,
  `accept_component`, `remove_component`). Suggestions refresh on changed
  snapshots (same reason keeps the row; vanished basis becomes `stale`), and
  only explicit confirmation invokes existing Inventory lifecycle/primary or
  stock transactions after rechecking source/target/identifiers/versions;
  stale/rejected/confirmed decisions are persisted and audited without
  automatic Inventory movement.
- Inventory ACL/archive/transfer/purge is enforced live: matches to archived,
  transferred or deleted assets are removed by the Inventory asset trigger and
  hidden from observation responses; cross-tenant users never receive asset
  IDs/names; Inventory purge is not blocked by agent references and never
  cascades into or deletes external objects. Media/snapshot evidence endpoints
  follow the same organization ACL and return only authorized summaries.

### 5.10 System-centric PC adoption and peripherals (0.5.3, review fixes in 0.5.4/0.5.5)

Migration 056 extends the existing discovered/matching/Inventory service and
keeps the legacy endpoints in section 5.5 compatible. Additional
session+CSRF endpoints:

- `GET /api/v1/agents/discovered-systems?org_id=&match_state=&q=&offset=` —
  paginated (100, offset <= 100000) discovered systems grouped by the stable
  system observation, agent and organization (not by hostname). Row fields:
  system observation id, org, agent, hostname/model/OS, last seen, match/accounting
  state, linked asset summary, internal/peripheral counts, discrepancy/open
  counts and source snapshot. Organization ACL is enforced; default matches
  include candidates; search covers facts, identifiers, linked asset and
  current components/peripherals.
- `GET /api/v1/agents/discovered-components?org_id=&class=&q=&offset=` —
  paginated technical observations and standalone peripherals (`class` empty,
  `internal` or `peripheral`); virtual NICs are omitted from this material
  list while remaining in raw snapshots.
- `GET /api/v1/agents/discovered/{id}/adoption-preview[?asset_id=]` — returns
  suggested host fields (prefilled name, inferred PC/server kind, strong serial,
  empty inventory number, `unrecorded` accounting), `strong_state`,
  `has_strong_id`, `can_create`, warnings (`weak_identity`, `strong_match`,
  `strong_conflict`, `already_linked`, `invalid_target`), candidate cards,
  per-internal-component preview (`create|reuse|conflict|ambiguous|skipped`)
  and per-peripheral candidates/action (`create|reuse|ambiguous`). Only a
  definitive serial/inventory strong match yields `reuse`; weak model/name
  suggestions yield `ambiguous` and require an explicit choice.
- `POST /api/v1/agents/discovered/{id}/adopt` —
  `{version, fields, asset_id?, peripherals:[{observation_id, include,
  inventory_number?, asset_id?, create_new?}], request_key}`. With no `asset_id` and
  `strong_state=unmatched`, one transaction creates the primary-inventory PC
  and its internal components (origin `primary_inventory`, no stock movements,
  no per-component actions); with `asset_id`, it links the system to an
  existing compatible active card without editing accounting fields. Server
  validates organization-scoped directory references (`user_id` staff,
  `department_id`, `location_id`, `responsible_id`), server-side unique
  inventory number (optional; never invented), kind `pc|server`, accounting
  state and `name`; `version` (required, >= 1) is optimistic concurrency and
  `request_key` gives idempotent replay with conflict on changed payload. Strong matches
  require linking and conflicts/ambiguity cannot be bypassed. A weak-ID
  system can be explicitly accepted only after the warning and remains bound
  to the agent and observation (no unsafe auto-merge). Monitors/printers become
  standalone `peripheral` assets linked to the host via the existing typed
  links (optional own inventory number); keyboards/mice/other peripherals are
  selectable or left observed (`include:false`). Automatic reuse requires
  definitive serial/inventory strong identity; model/name or EDID-only
  suggestions require explicit `asset_id` selection or `create_new:true`, and
  weak ambiguity without a choice is rejected. A serial-less shared printer
  card can be explicitly selected and reused across PCs; one model is not
  automatic proof of shared physical identity. Legacy 0.5.2 `kind=component`
  monitor/peripheral cards are also reused via explicit selection/strong
  identity and linked without rewriting their kind, parent or fields (outside
  internal reconciliation). Every write uses existing Inventory
  lifecycle/audit/versioning and `agent_requests` idempotency; failure rolls
  back the whole operation.
- `GET /api/v1/inventory/assets/{id}/agent` — organization-ACL agent context
  for an asset card: linked system observation, agent, latest snapshot and
  snapshot history, discrepancies, composition reconciliation proposals and
  connected standalone peripherals.

  **0.5.4 review fixes (migration 057):** two same-model monitors with
  distinct serials are distinct assets (name matching is disabled whenever the
  observation has a strong identifier or the target card has a strong
  identity), explicit target selection validates organization, kind/type,
  manufacturer, strong-ID conflict and compatibility. Existing 0.5.3 links
  that violate these rules are reported as open `accounting` discrepancies
  with `details.reason=peripheral_link_review` and serial/issue context; cards,
  links and history are not changed automatically. Linux GPU deduplication
  uses physical PCI BDF (retaining identical GPUs in different slots while
  deduplicating repeated DRM nodes), and Windows disk matching uses only a
  non-placeholder serial that is unique on both WMI disk lists (no order,
  model or size fallback; missing/ambiguous fields stay untouched).

  **0.5.5 review fixes (migration 058):** the sysfs fallback takes the final
  endpoint PCI BDF rather than an upstream bridge, so identical GPUs behind one
  bridge remain distinct. `peripheral_asset_has_strong` counts the card's own
  normalized `inventory_number`; automatic peripheral strong matching is
  limited to serial/inventory identity (EDID hash or model/name never
  auto-merges individual peripherals). Weak name candidates are explicit
  choices: `asset_id` reuses an existing validated card, `create_new:true`
  creates a separate card (and cannot bypass a strong candidate). Shared
  serial-less printers remain reusable by explicit selection with atomic
  concurrent linking. Migration 058 flags legacy weak-name, EDID-only and
  inventory-only links as `peripheral_link_review` discrepancies with
  `issue=weak_identity_unverified`/`strong_identifier_unverified`, preserving
  all cards and links.

### 5.6 Installation artifacts and offline import

Artifacts group (section 6):

- `GET /api/v1/mirv-agent/artifacts/manifest.json` — immutable release
  catalog manifest (version, os, arch, artifact filename, sha256, size,
  min_version, published_at).
- `GET /api/v1/mirv-agent/artifacts/install.sh` and `/install.ps1` — generic
  bootstrap scripts that accept `--url/--key/--org/--department/--location`
  (or PowerShell parameters `-ServerUrl/-Key/-Org/-Department/-Location` and
  MSI/EXE properties `URL/KEY/ORG/DEPARTMENT/LOCATION`), rely on the configured
  MIRV server over verified TLS as the trust source, select the matching
  platform/artifact from the catalog, verify artifact size/SHA-256 before
  execution, write a protected enrollment bootstrap and invoke the native
  installer; they contain no embedded registration secret and require no
  publisher/signing keys. The shell script also supports `--uninstall` with
  explicit `--preserve-credentials|--revoke-credentials`; the PowerShell script
  supports `-Uninstall -Credentials preserve|revoke`. Credential removal on
  uninstall is local only: it removes the local configuration/state and never
  claims that the server credential was revoked. The existing server-side
  revocation is the administrator browser API
  `POST /api/v1/agents/{id}/revoke`; there is no agent-authenticated
  self-revoke API in v1.
- Linux packages: `agent/packaging/linux/build-packages.sh` builds DEB and RPM
  for amd64/arm64. Both packages use `/etc/mirv-agent/bootstrap.json` (0600)
  as the noninteractive preseed enrollment file; upgrade preserves existing
  configuration/credentials, package removal preserves credentials, and DEB
  purge or explicit `mirv-agent uninstall --credentials revoke` removes only
  local credentials/state (server credential revocation remains an explicit
  administrator action). Service and init templates live only in
  `agent/packaging/linux/` and are embedded into the agent binary (no duplicate
  heredocs in install scripts).
- Windows installers: `agent/packaging/windows/build-packages.sh` builds a
  single NSIS EXE containing modern+legacy binaries (silent `/S`, choosing the
  build by Windows version) and separate modern/legacy MSI packages (`/qn`,
  properties `URL`, `KEY`, `ORG`, `DEPARTMENT`, `LOCATION`, `BOOTSTRAP`, and
  `REVOKE=1`/`CREDENTIALS=revoke` for explicit local credential removal). MSI
  properties are added to `SecureCustomProperties`, `MsiHiddenProperties`
  hides secret/deferred-action properties from MSI logs, and deferred custom
  actions receive parameters through immediate `CustomActionData` setters and
  fail installation/uninstallation on non-zero exit. The PowerShell script
  downloads the artifact from the configured server, verifies its size and
  SHA-256 in managed code and writes the enrollment bootstrap with a
  SYSTEM/Administrators ACL.
  Installers create `%ProgramFiles%\MIRV\Agent`, `%ProgramData%\MIRV\Agent`,
  and service `MirvAgent`; the bootstrap file is removed after enrollment.
  The Windows service currently runs under SCM LocalSystem because the
  accepted #221 helper inherits the service token, replaces the binary under
  ProgramFiles, and controls the service while ACLs remain
  SYSTEM/Administrators only. Switching to LocalService would require granting
  the service write access to protected product/state paths and a separate
  privileged update mechanism; this security/architecture change is reported
  as a blocker pending owner approval.
- `GET /api/v1/mirv-agent/artifacts/{version}/{artifact}` — allowlisted
  immutable installers/packages (DEB/RPM/MSI/EXE/binary) with `sha256`/size
  checks; no directory traversal, no arbitrary file serving, rate limited.
- Ready-to-use installers/commands are generated only in the authenticated
  `POST /api/v1/agents/registration-keys` response (section 5.2), because the
  secret is stored only as a digest and cannot be retrieved later. Generated
  commands warn that the key is a secret and must not be logged or shared.
  Generated scripts do not put the key in GET URLs, logs or world-readable
  files; bootstrap parameters are mode 0600 (Windows ACL SYSTEM/Administrators)
  and removed after enrollment.

Offline import:

- `POST /api/v1/agents/import/preview` — session+CSRF, `{org_id, snapshot}`
  (JSON <= 4 MiB uncompressed) where the caller has write permission on the
  active organization. Strict schema/size/redaction validation; returns
  validation errors/warnings, `sample_id`, `content_sha256`,
  duplicate/conflict state, candidate matches and affected counts. Preview
  performs no writes.
- `POST /api/v1/agents/import` — same body plus `request_key` and optional
  `content_sha256`; commits idempotently through the same observation/matching
  pipeline, creates a discovered observation/candidate and never creates an
  agent or asset automatically (`auto-create` policy still applies only as
  explicitly configured; import preview shows the result first). Duplicate
  identical sample/content is `200 duplicate`; same sample different content
  is `409`; invalid schema is `422`; size is `413`. Audit records the import,
  organization, user and payload hash, never raw sensitive payload.

### 5.7 MCP tools (v1)

MCP shares the authorized service layer and audit, requires explicit
`org_id`, intersects token organization scope with current membership role,
uses request keys/versions and returns no secret values. v1 read tools:
`list_agents`, `get_agent`, `list_agent_history`, `list_agent_requests`,
`list_registration_keys` (metadata only), `list_schedules`, `list_discovered`,
`list_discrepancies`, `list_stock_suggestions`, `list_inventory_suggestions`,
`get_agent_policy`.
Permitted write tools: `write_schedule`, `write_group`, `create_agent_request`,
`bulk_agent_request`, `cancel_agent_request`, `resolve_discovered_match`,
`resolve_discrepancy`, `resolve_stock_suggestion`,
`resolve_inventory_suggestion` (only where the MCP
credential has write scope and the user has write role), `write_agent_policy`.
Explicitly excluded from MCP: creating or revealing registration-key secrets,
rotating or revealing individual credentials, reading/exporting raw snapshot
payloads outside authorized read tools if it could leak secrets (snapshots
are metadata/redacted), reading Vault/Runbooks or any other module's secrets.
Every tool checks live ACL and writes audit; a credential cannot become a
browser session or agent credential. OAuth scope naming for agent tools is
added explicitly before implementation and tested for existing tokens.

### 5.8 Production admin UI (stage 9)

The React/TypeScript/Vite application in `web/` implements the stage 9 Agent
workspace against the authorized `/api/v1/agents/*` and public artifact
endpoints in `web/src/Agents.tsx`, `AgentKeys.tsx`, `AgentSchedules.tsx`,
`AgentRequests.tsx`, `AgentImport.tsx`, `AgentDiscovered.tsx`,
`agentCommon.tsx` and `agent.css`:

- Agents list with local per-module organization filter defaulting to all
  accessible organizations, status/OS/group/search filters and paging; no
  snapshot-retention setting is exposed (changed-state history is permanent
  for the agent lifetime).
- Registration keys (org/instance scopes, optional directory bindings,
  expiry/use limits), one-time secret + server-generated Linux/Windows install
  commands, copy/dismiss and confirmed revocation; pending keyless
  registration queue with organization selection and approve/reject; install
  screen with direct configured package downloads (Linux DEB/RPM amd64/arm64,
  Windows EXE modern+legacy and modern/legacy MSI), pending-approval default
  and optional automatic-key mode, version/platform/mode/instructions, no
  raw artifact/manifest/SHA/bytes table or retry button, and Shell/PowerShell
  as extra variants.
- Agent card with connection status separately from latest inventory request
  state/time/readable error reason, snapshot link, linked Inventory asset(s)
  and discovered device(s), effective schedule, localized active requests and
  history (no raw event/error codes), version history and confirmed
  server-side actions (manual inventory/config/diagnostics request,
  credential rotation with one-time secret, revocation, archive/restore).
  Raw v1 snapshots are listed as the permanent history of changed states,
  viewed by section or JSON and downloaded without requiring Inventory
  matching, candidate selection or asset binding.
- Schedules (global/org/group/agent; interval/time/CRON; timezone, jitter,
  enabled override) with role-gated create/edit/delete, effective-schedule
  preview and standard pagination of agent/group targets beyond the first
  100 rows (including search for agent targets).
- Addressed requests list with bulk launch (inventory/config/diagnostics,
  bounded jitter, standard agent pagination/search preserving selection across
  pages and the server limit of 100 agents per batch), confirmed
  individual/bulk cancel and request detail with transition history; no lease,
  universal command or new queue exists.
- Offline JSON import with explicit organization write scope, file/text input,
  preview validation summary, idempotent commit/duplicate/conflict feedback;
  commit follows the same observation/matching pipeline and never creates an
  agent automatically (explicit auto-create policy still creates only
  unrecorded cards).
- Discovered devices (`AgentDiscovered.tsx`, `AgentSystemDetail.tsx`,
  `AgentAdoptionForm.tsx`, `AgentPolicies.tsx`, `AgentAssetContext.tsx`) with a
  system-centric main list: paginated discovered systems grouped by stable
  observation/agent/org, local org/state/search filters, readable PC
  configuration and separate peripherals, collapsed technical identifiers/raw
  facts, visible accept/link/ignore actions, one-step adoption preview/form
  with organization-scoped directory pickers, and direct navigation to the
  asset card and back. Technical observations/peripherals remain available in
  a separate tab; discrepancies/stock/composition suggestions have both a
  global tab and per-system context. Organization auto-create policy moved to
  **Settings -> Discovered-device policies** (owner/admin write, read-only
  otherwise). Confirms use the Inventory lifecycle with explicit feedback.
  Viewer writes are hidden; no global organization selector is introduced.
- Asset card agent context (`AgentAssetContext.tsx`) shows linked agent,
  latest snapshot/snapshot history, discrepancies, reconciliation proposals
  and connected standalone peripherals with navigation to the discovered
  system and agent card.

All screens provide RU/EN, light/dark, keyboard focus and native dialogs,
loading/empty/error states, one heading per page and at most one back control
on the agent card; no global organization selector is introduced. Write
actions are hidden for viewers and instance administration grants no implicit
organization access. Browser coverage lives in `web/agents-smoke.mjs` and
runs in `tests/compose-smoke.sh` (Chromium and, when enabled, Firefox).

### 5.9 Keyless enrollment queue and configured package downloads (0.5.2)

- `GET /api/v1/agents/enrollments?offset=` lists pending keyless
  registrations (hostname, OS, arch, agent version, capabilities, identity
  fingerprint, timestamps) with `LIMIT 100 OFFSET` pagination, independent
  of the registered-agent pagination. It returns no credentials/secrets and
  triggers bounded 24-hour stale-pending cleanup. Pending queue cap (500
  active records) and insert occur under the existing enrollment advisory
  lock; creation is rate-limited and coalesced by identity digest. Approved
  and rejected records are retained; rejected identities cannot re-register.
  `POST /api/v1/agents/enrollments/{id}/approve` with `org_id` and
  `request_key` requires instance admin or owner/admin of a chosen active
  organization and creates the agent plus `enroll` inventory request
  idempotently. `POST /api/v1/agents/enrollments/{id}/reject` with
  `request_key` records a terminal rejection. Both use audit and request-key
  replay/conflict rules. The UI has its own previous/next controls for the
  pending queue and refreshes the current page after approve/reject.
- `GET /api/v1/mirv-agent/install-options` returns the serving origin,
  released version and download metadata; `GET
  /api/v1/mirv-agent/install-packages/{variant}` serves public keyless
  configured packages (`linux-deb-amd64`, `linux-deb-arm64`,
  `linux-rpm-amd64`, `linux-rpm-arm64`, `windows-exe`,
  `windows-msi-modern`, `windows-msi-legacy`) with `Cache-Control: no-store`.
  `POST /api/v1/agents/install-packages` (authenticated session + CSRF,
  JSON `variant`, `key`, optional `org_id` for unbound instance keys)
  validates an active, unexpired, unrevoked, unused-limit registration key
  with permission/organization checks via
  `mirv_agent.registration_key_package`, embeds the key and
  organization/bindings only into the returned package, and never puts the
  key into a URL, filename, response header, log or shared cache. Invalid,
  revoked, expired or exhausted keys return `401 invalid_registration_key`;
  an organization key resolves its own binding even when `org_id` is omitted;
  an unbound instance key without `org_id` returns `400
  organization_required`, so the authenticated UI asks for an explicit
  organization. The install page accepts a previously saved active key in a
  password input after reload (never stored in browser storage or URL) and
  keeps keyless pending mode as the default. Packaged artifacts embed a fixed placeholder bootstrap; the server
  patches the exact server origin (and optional key) in memory while keeping
  artifact updates and SHA-256 verification unchanged. Linux packages contain
  `/etc/mirv-agent/embedded-bootstrap.json` consumed and removed by postinst,
  Windows EXE extracts a protected embedded bootstrap, and MSI passes a
  hidden base64 property to `install --bootstrap-base64`; Shell/PowerShell
  remain optional extra variants with keyless or key mode.

## 6. Artifacts and server-trusted updates

- The configured MIRV server is the trust source for installers and updates
  (owner decision 27.12.2026). There is no publisher PKI, developer/instance
  signing key, key ring, rotation/revocation or GitHub Actions signing secret.
  The administrator trusts the deployed MIRV image and controls its updates;
  server compromise is an accepted risk for update distribution. The
  repository default catalog is empty/fail-closed; branch pushes never publish
  a release.
- CI builds `agent/` as a separate module and provides packaging build
  scripts for Linux DEB/RPM/shell and Windows EXE/MSI (including mandatory
  legacy Windows build). The manual release workflow
  (`workflow_dispatch` only) builds all 11 supported artifacts, writes
  `manifest.json` entries with version, artifact, os, arch, sha256, size,
  min_version and published_at, and embeds the manifest, installers and
  immutable artifacts into the MIRV image. Release builds require an explicit
  validated `min_version` (`--min-version` in `build-release.sh`, and the
  `min_version` workflow input for `publish`, validated as semver not newer
  than the release tag); for `v0.5.1` the minimum compatible installed version
  is `0.5.0` (recommended for `v0.5.2` through `v0.5.6` as well). The image serves
  `/api/v1/mirv-agent/artifacts/manifest.json`, `install.sh`, `install.ps1`,
  `/{version}/{artifact}`, `install-options` and configured download packages
  from the exact verified build.
- Update request payload contains only manifest fields
  (`version`, `artifact`, `os`, `arch`, `sha256`, `size`, `min_version`).
  The agent downloads only from its configured server over verified TLS with
  size/time limits (loopback HTTP is development-only), checks platform,
  artifact name, SHA-256, size, semantic version and min_version, stages the
  artifact with private permissions and writes the protected handoff request
  plus atomic `update-handoff` marker. No artifact is installed before these
  checks.
- A narrow privileged helper (`mirv-agent apply-update --config ... --request
  ... --installed ...`, invoked by the Linux `mirv-agent-update.path`/
  `.service` units or SysV `mirv-agent-updater` watcher, and by a protected
  helper copy on Windows) re-reads the handoff and revalidates staged file
  ownership/permissions, size/SHA-256, installed/candidate identity,
  version/min_version and upgrade direction. It copies the installed binary to
  `.previous` and atomically replaces the installed path with the candidate,
  so the installed binary is never absent between renames; interrupted
  recovery restores `.previous` before probing the installed version. It
  requests `awaiting_restart`, restarts the service and confirms fresh
  target-version health after restart. Failure before/after restart restores
  `.previous`, restarts and confirms the old version, reporting
  `rolled_back`/`rollback_completed`; inability to restore/confirm reports
  `failed`/`rollback_failed`. Already-at-target skips reinstall and verifies
  installed size/SHA-256. External version/service/watcher commands have hard
  timeout/output bounds. Linux update readiness works when the unprivileged
  agent checks the root-owned watcher status (PID liveness via `/proc` when
  signaling is not permitted) and fails closed when no watcher is active.
- Update results report the actually running version; startup reconciliation
  verifies version/artifact/binary SHA-256 and diagnoses mismatch instead of
  trusting local state. The server accepts update success only when reported
  actual version matches target; mismatch/non-succeeded is terminal `failed`
  requiring a fresh request (no automatic retry loop). Local update states are
  `pending -> accepted -> downloading -> installing -> awaiting_restart ->
  succeeded|failed|rolled_back` with no lease/expiry/command journal.
- Tests cover wrong/missing/oversized/short artifact, hash/size mismatch,
  platform/version/min_version errors, unsafe staged file, replaced/corrupted
  install, service restart/health failure and `.previous` rollback for Linux
  amd64/arm64 and Windows modern/legacy builds, plus full unsigned catalog
  build/serve/install/update e2e, generated `v0.5.2`–`v0.5.6` manifests with
  `min_version=0.5.0`, configured keyless/auto package installs, the
  isolated `0.5.0 -> 0.5.1` update scenario, `0.5.1 -> 0.5.2` upgrade
  coverage and the `0.5.2 -> 0.5.5 -> 0.5.6` upgrade chain with automatic
  privileged SMBIOS helper integration (server schema and agent update path).
  Compatibility with earlier signed-build
  agents/bootstrap files and migration 051 are described in
  [agent-operations.md](agent-operations.md).

## 7. Snapshot JSON Schema v1

Canonical schema:
`docs/schemas/mirv-agent-snapshot-v1.schema.json` (Draft 2020-12).
Golden fixtures:
`tests/fixtures/mirv-agent/snapshot-windows-agent.json`,
`snapshot-linux-agent.json`, `snapshot-offline-partial.json`,
`agent/internal/collector/testdata/golden/linux-amd64.json`,
`linux-arm64.json`, `windows-amd64.json`, `windows-legacy-amd64.json`
(collector fixture output), plus
invalid fixtures used by `tests/mirv-agent-schema-smoke.mjs`.

Envelope fields:

| Field | Meaning |
|---|---|
| `schema_version` | integer constant `1` |
| `sample_id` | UUIDv4 generated once per collection and reused on retries |
| `source` | `agent` (installed agent upload) or `offline` (portable collect); import normalizes database origin to `offline-import` |
| `agent_id` | required UUID when `source=agent`; null/absent for offline |
| `collected_at` | UTC RFC3339 timestamp |
| `agent_version`, `collector_version` | semver strings |
| `host` | `{hostname, domain?, fqdn?}` |
| sections | `system`, `smbios`, `bios`, `baseboard`, `chassis`, `cpu`, `memory`, `disks`, `gpus`, `nics`, `monitors`, `os`, `software`, `peripherals`, `virtualization`; optional/nullable when a collector cannot run |
| `warnings`, `errors` | bounded arrays of `{code, message, collector?, occurred_at?}`; partial collection is not deletion |

Section facts:

- `system`: hostname/domain/arch, boot time, UEFI/Legacy/unknown, TPM
  presence/version, hardware vendor/model.
- `smbios`, `bios`, `baseboard`, `chassis`: vendor/manufacturer, model,
  version/date, system UUID, serial, SKU, asset tag; placeholder values
  (`To be filled by O.E.M.`, `Default string`, `None`, zero/F UUIDs, empty
  MACs) are filtered by collector/normalizer.
- `cpu`: sockets with socket, model, vendor, cores, threads, frequency MHz,
  optional serial/asset tag.
- `memory`: total bytes and individual DIMMs (locator/bank, size, type,
  speed, manufacturer, part/serial/asset tag).
- `disks`: model, serial, asset tag, size, media type HDD/SSD/NVMe/RAID/
  unknown, interface, firmware, optional volumes with capacity/filesystem
  only (no arbitrary file contents).
- `gpus`: model, vendor, PCI ID, optional serial/VBIOS.
- `nics`: name, MAC and permanent MAC as **weak** identifiers, type, virtual
  flag, observed IP addresses with UTC observation timestamps.
- `monitors`: EDID manufacturer/model, serial, product code/week/year, size,
  connector, EDID hash.
- `os`: name/version/build/architecture, installation id and machine id as
  weak identifiers, installed date.
- `software`: packages/apps with name, version, publisher, installed_at,
  architecture, source `registry|msi|dpkg|rpm|other`, product code; no
  license keys, bounded count/truncation/deduplication.
- `peripherals`: USB/Bluetooth/printers: kind, name, VID/PID, serial,
  device class, connected.
- `virtualization`: hypervisor, type physical/vm/container/unknown,
  instance/provider id when present.

Unknown facts must be `null` or absent, never `0` or `false`; known fields
type/format/length/range validated; unknown future properties are tolerated
in v1 and ignored by older servers; backward compatibility uses capability
negotiation rather than breaking v1. Collectors never collect documents,
browse history, passwords, license keys, process command lines or arbitrary files;
production collection is isolated in one short-lived same-binary
`collect-worker` child process whose strict startup gate and allowlisted
environment exclude configuration/credentials and recursive collection.
The parent owns the real deadline, bounded stdout/stderr and canonical
JSON validation/persistence, preserving the previous snapshot on failure.
On Unix the worker is a separate process group: termination signals the
whole group (`kill(-pgid, SIGKILL)`) and never signals individual scanned
PIDs, so a reused PID/PGID cannot be signaled. There is no pidfd-based PID
reservation; after the leader is reaped, `/proc` is used only to classify
members of the owned process group and `kill(-pgid, 0)` probes group
identity, with bounded entries and fail-closed uncertainty. Containment is
held until the kernel reports the group gone and an unreapable worker
degrades collection and blocks new workers until it exits; a single bounded
reaper (20ms..500ms backoff) drives that wait and is stopped on cleanup.
On Windows the worker is assigned to a Job Object with
`KILL_ON_JOB_CLOSE` before the startup gate opens, and job containment
(`ActiveProcesses==0`) is checked before the Job Object handle is
released; fail closed if isolation or termination cannot be established
(Go 1.20 compatible, no unbounded `taskkill`). Repeated timeouts must
not accumulate goroutines, descriptors, handles or child processes.
Registry subkey enumeration accepts the partial result returned with
`io.EOF`, rejects other errors and caps names; all source reads,
directory listings and internal command trees are bounded and command
child processes are terminated with their descendants. Windows runtime
isolation is only claimed by the legacy cross-build, not executed in CI.
Server validates schema, redacts disallowed values and enforces 4 MiB
uncompressed JSON, array/string limits, gzip compression and permanent
changed-state history for the lifetime of the agent record (no time-based
snapshot retention; other cleanup unchanged).
At-rest storage is compressed `bytea` payload plus bounded summary `jsonb`,
not an executable/script store.

## 8. Database schema `mirv_agent` (migrations 035+)

Migrations 001–034 stay unchanged. Implemented additive split (implementation
details may refine column names without changing contracts):

- **035 `agent_core`**: schema `mirv_agent`; `registration_keys`,
  `agents`, `agent_credentials`, `agent_events`, `agent_requests`,
  `agent_audit_events`; enrollment/authentication functions; archive/purge
  guards and handlers.
- **036 `agent_schedules_commands`**: historical `groups`, `group_members`,
  `schedules`, `commands`, `command_events`, effective-schedule function,
  scheduler materialization/expiry functions (command queue tables/functions
  replaced by 042).
- **037 `agent_snapshots_observations`**: `snapshots`, `observations`,
  `observation_identifiers`, `observation_assets`, `discrepancies`,
  `stock_suggestions`, `agent_policies`, import/validation functions.
- **038 `agent_artifacts_audit`**: initial `artifact_releases` metadata and
  audit/retention cleanup/MCP integration functions (signature columns and
  functions later removed by 051).
- **039 `agent_schedule_hardening`**: historical command expiry/delivery
  materialization (superseded by 042); strict cron/timezone validators;
  classic DOM/DOW OR day matching, Sunday `0/7` union, ten-year rare-date
  search and shared DST gap/overlap helpers.
- **040 `agent_single_snapshot`**: historical migration 036 remains
  unchanged; `agent_config` drops the removed `queue_bytes` limit and
  advertises `snapshot_bytes`/`result_bytes`. Cached schedule/no-catch-up
  semantics, deterministic MD5 jitter, set-based materialization and
  effective-schedule cleanup originate here.
- **041 `agent_command_lease_renewal`**: historical lease-renewal helper
  (removed by 042).
- **042 `agent_requests`**: replaces the leased command queue with
  server-addressed `requests` and append-only `request_events`. Preserves
  existing command rows and event history by mapping states (`queued`,
  `delivered`, `accepted` to `pending`/`running`, canceled/expired/superseded
  to `canceled`) and coalescing pending requests per agent/kind to the latest;
  drops old command tables/functions. Adds `request_json`,
  `request_payload_valid`, `request_result_valid`, `requests_list`,
  `request_detail`, `request_create`, `request_cancel`, `requests_bulk`,
  `requests_cancel_bulk`, `request_result` (which also verifies the reported
  update version against the target before accepting success), `new_request`,
  and replaces
  `enroll`, `agent_config`, `scheduler_tick`, `agent_list_json`,
  `agent_detail`, `agent_history`, `artifact_for_update`,
  `purge_organization`, `integration_call` and `agent_set_archived`.
  States are `pending|running|succeeded|failed|canceled` with no lease,
  expiry, attempt, delivery-after or cancel-requested columns. Scheduler
  merges jitter into `scheduled_for`, coalesces pending/running scheduled
  inventory and pending manual/bulk inventory, and cancels stale pending
  scheduled requests with `schedule_changed` events. Requests are capped at
  50 pending/running per agent; updates require a matching active artifact
  entry and reject a second running update. Request idempotency keys are
  `agent.request.create`, `agent.request.bulk`, `agent.request.cancel` and
  `agent.request.cancel_bulk`; audit object is `agent_request`.
- **043 `agent_snapshot_history`**: owner decision 25.12. Adds
  `agents.last_inventory_at` and `snapshots.state_sha256`; only material
  changed agent states create historical rows, unchanged accepted snapshots
  update `last_inventory_at` without a row and store a compact receipt in
  `agent_requests` (`actor_type='agent'`, operation `agent.snapshot`, content
  hash plus receipt metadata, no payload) so replay/conflict checks work after
  later changes. Existing rows backfill `state_sha256=content_sha256`; one
  extra snapshot is acceptable on the first post-upgrade collection from a
  pre-release database. Replaces snapshot/receipt/import functions and
  `agent_list_json`, and removes time-based snapshot deletion from
  `retention_cleanup` (the 30-day request cleanup skips snapshot receipts;
  other request/rate-limit cleanup unchanged; snapshot history and receipts
  are permanent for the agent record).
- **044 `agent_inventory_matching`**: TMS #222. Adds
  `observations.identity_key`/`manual_action` (with backfill for existing
  rows), placeholder/normalized matching helpers, stable observation
  upsert/last-seen, strong/weak/conflict/ambiguous classification, partial-
  collection-safe missing/added/changed discrepancy history, matched host
  attachment metadata for warehouse suggestions, explicit manual link/create/
  ignore/unlink, and stock-suggestion confirm calling `mirv_inv.stock_write`
  `extract` in the same transaction with request-key replay. Adds an Inventory
  asset trigger removing stale matches on archive/transfer/disposition/delete;
  agent foreign keys to Inventory become `ON DELETE SET NULL` so Inventory
  purge never blocks or cascades. Replaces snapshot/import/observation/
  discrepancy/stock-suggestion functions and grants.

Core tables and invariants:

- `registration_keys(id, key_kind 'instance|org', org_id, label, digest
  bytea UNIQUE, binding_department_id, binding_location_id, expires_at,
  max_uses, used_count, revoked_at, created_by, created_at, last_used_at)`:
  `digest=sha256(secret)` only; `key_kind='instance'` permits `org_id NULL`,
  `key_kind='org'` requires non-null org; binding references active
  same-org directory record; counters/checks constraints.
- `agents(id, org_id, created_by_key_id, hostname, os, arch, agent_version,
  collector_version, capabilities jsonb, config_revision, last_seen_at,
  last_inventory_at, enrolled_at, archived_at, revoked_at, version, timestamps)`:
  org fixed at enrollment; composite `(org_id,id)` uniqueness for tenant
  integrity; credentials/history reference `(org_id,agent_id)`.
- `agent_credentials(id, org_id, agent_id, digest bytea UNIQUE, state
  'active|rotating|revoked', created_at, rotated_at, revoked_at,
  last_used_at, overlap_until)`: secret prefix `mirva_`; no plaintext;
  bounded overlap; revoke/archive/deletion invalidates.
- `agent_events` and `agent_audit_events` append-only: org_id, actor_type
  user/agent/system/mcp, actor id nullable (agent id or user id), action,
  object type/id, occurred_at, redacted details; no secret/credential/hash.
  User-admin actions also append to existing `mirv.audit_events`; agent/system
  events use `mirv_agent` audit because `mirv.audit_events.actor_id` is a
  user FK. Minimal audit survives org purge; runtime has no UPDATE/DELETE
  grant on audit/history tables.
- `agent_requests(actor_type, actor_id, org_id, operation, request_key,
  fingerprint bytea, result jsonb, created_at, PRIMARY KEY(actor_type,
  actor_id, request_key))`; actor types `user|mcp|agent`; fingerprint includes
  operation/tenant/payload; replay with same key returns original result,
  mismatch 409. Agent unchanged-snapshot deliveries use
  `actor_type='agent'`, `operation='agent.snapshot'`, `request_key=sample_id`,
  `fingerprint=content_sha256` and compact receipt metadata in `result`
  (never payload); snapshot receipts are skipped by 30-day request cleanup and
  tombstoned with other request rows on organization purge.
- `groups(id, org_id, name, description, version, archived_at, timestamps,
  UNIQUE(org_id,name))`; `group_members(org_id, group_id, agent_id PRIMARY
  KEY, UNIQUE(agent_id))` enforces one group per agent in v1 and same-org
  composite FKs.
- `schedules(id, scope_type, scope_id, org_id, kind, interval_seconds,
  time_of_day, cron_expr, timezone, jitter_seconds, enabled, version,
  created_by, timestamps, UNIQUE NULLS NOT DISTINCT(scope_type,scope_id))`
  with checks for kind-specific fields, timezone validity, jitter 0..3600
  and scope/org consistency. Global rule is `(scope_type='global', scope_id
  NULL, org_id NULL)`; org rule is `(scope_type='org', scope_id=org_id)`;
  group/agent rules set `scope_id` to the group/agent id and `org_id` to its
  owning org; references must match org via function checks.
- `requests(id, org_id, agent_id, kind, reason, payload jsonb, state
  'pending|running|succeeded|failed|canceled', requested_by, batch_id,
  schedule_id, scheduled_for, result jsonb, error_code, error_message,
  created_at, updated_at, version)` and append-only `request_events`;
  unique scheduled key `(agent_id, schedule_id, scheduled_for)` when
  schedule_id is not null; indexes by org/state/time; result size bounded.
  No lease, expiry, attempt or delivery-after columns. A partial unique index
  allows only one active (`pending`/`running`) update request per agent and a
  pending request per agent/kind is coalesced by cancelling older pending
  rows; active requests are capped at 50 per agent.
- `snapshots(id, org_id, agent_id, source, sample_id uuid, schema_version,
  content_sha256 bytea, state_sha256 bytea, payload bytea, payload_bytes,
  uncompressed_bytes, collected_at, received_at, agent_version,
  collector_version, warnings jsonb, errors jsonb, summary jsonb,
  imported_by, retention_until, UNIQUE(org_id, sample_id))`; composite
  org/agent integrity; `source=agent` requires agent_id, offline requires
  imported_by; payload gzip/canonical JSON; checks size limits. `state_sha256`
  is the path-scoped normalized configuration state used to store only changed
  agent states; `retention_until` remains for schema compatibility but snapshot
  history is never time-pruned. Unchanged accepted deliveries leave no row
  here and are tracked by compact `agent_requests` receipts.
- **045 `agent_primary_inventory`**: owner review 25.12. Adds
  `assets.origin` (`primary_inventory` for discovered primary intake; default
  empty), `observations.primary_adopted_at`, Inventory history `actor_type`
  (`user|system`, nullable `actor_id` for system) and system actor support in
  `mirv.audit_events` (`actor_type`, nullable `actor_id`, system insert policy
  without impersonating a user session). Adds typed identifier normalization
  and matching helpers, ignores asset tags as automatic strong match keys
  (weak candidates), preserves manual ignore/unlink across snapshots, hardens
  family-specific primary intake inside `mirv_inv.primary_inventory` using
  existing Inventory tables/composition triggers/history with no stock
  movement, and tightens stock suggestions to unique reasoned matches with
  stale invalidation and confirm-time recheck. Replaces affected discovery/
  match/suggestion functions and Inventory detail to expose `actor_type`.
- **046 `agent_identity_duplicates_conflicts`**: second owner review 25.12.
  Adds `asset_type_matches` and updates matching/candidates for compatible
  device kinds, multiplicity-aware component observation keys in
  `process_observations`, organization-wide component duplicate/ambiguity
  detection in `primary_inventory` with conflict/ambiguous candidate results
  (no automatic movement/duplicates), target-PC binding recheck in
  `stock_suggestion_resolve`, and manual host rebind mismatch detection
  (`accounting` discrepancy and component conflict; Inventory unchanged).
- **048 `agent_incomplete_multiplicity_manual`**: review 26.12 after 561f895.
  Adds `snapshot_incomplete`, `component_payload_key`,
  `observation_asset_compatible`; updates `reconcile_system` for incomplete
  snapshot absence safety, occupied-asset tracking, serial-less group
  multiplicity matching, manual-link precedence/conflict and remove-confirm
  completeness/ignored presence checks. Replaces `primary_inventory` to honor
  `no_reuse` for acceptance of additional serial-less components.
- **058 `inventory_pc_identity_fixes`**: TMS #380 0.5.5 review fixes.
- **059 `agent_linux_memory_facts`**: TMS #381 0.5.6 Linux SMBIOS memory facts
  recovery, PC+slot module identity, unavailable-DMI carry-forward and
  unchanged/duplicate snapshot fact merge; published earlier migrations are
  not edited. The Linux agent uses a fixed-interface root-only oneshot helper
  (`mirv-agent smbios-collect`) activated by `mirv-agent-smbios.path`/`.service`
  (or SysV `mirv-agent-smbios`) to read only the fixed DMI table and write
  atomic root:mirv-agent results; the main agent service stays unprivileged.
  Published migrations 056/057 are not edited. Restricts automatic peripheral
  strong matching to serial/inventory identifiers (excluding EDID hash as
  automatic proof), adds the card's normalized `inventory_number` to
  `peripheral_asset_has_strong`, replaces preview/adopt logic so weak name
  candidates are never auto-reused and require explicit `asset_id` or
  `create_new:true` choice (strong candidates cannot be bypassed), and
  non-destructively flags legacy weak/EDID/inventory links as open
  `peripheral_link_review` discrepancies with serial/inventory context.
- **057 `inventory_pc_review_fixes`**: TMS #380 repeat-review fixes for 0.5.4.
  Published migration 056 is not edited. Replaces peripheral candidate and
  adoption compatibility helpers so strong identifiers (serial/inventory)
  never fall back to model/name merging; name fallback is limited to
  observations and cards without strong identities; explicit targets verify
  type, organization, manufacturer, strong-ID conflict and compatibility.
  Non-destructively scans existing active peripheral links and creates open
  `accounting` discrepancies with `details.reason=peripheral_link_review`
  (issue and observed/target serials) without unlinking, deleting or rewriting
  cards or links; existing helper privileges are revoked from runtime except
  `discovered_adopt`.
- **056 `inventory_pc_adoption`**: TMS #380. Adds virtual-NIC/peripheral
  classification helpers and triggers, filters virtual NICs from material
  identifiers/proposals/discrepancy & stock lists, extends `primary_inventory`
  host fields (inventory number, accounting, directory references,
  manufacturer/model/serial/source snapshot, origin), extends
  `link_catalog` for host<->peripheral links, adds system-centric discovered
  system/component lists, enriched discovered detail (components, agent,
  linked asset, context discrepancies/stocks, candidates), adoption
  preview/adopt functions with role/ACL/idempotency/version/audit, and
  `mirv_inv.asset_agent_context` for the asset card. Existing tables are
  extended in place; legacy observations, manual cards, links, history,
  policies and raw snapshots are preserved and old snapshots are filtered at
  query time without deletion.
- **054 `agent_keyless_enrollment`**: TMS #352 (review round 2 adds
  challenge/TTL/atomic queue). Adds private
  `enrollments(id, identity_digest UNIQUE, public_key, hostname, os, arch,
  agent_version, capabilities, status pending|approved|rejected, org_id,
  agent_id, decided_by/at, timestamps, last_request_at)` and
  `enroll_challenges(identity_digest, challenge_digest UNIQUE, origin,
  expires_at, used_at, created_at)` with forced RLS/deny policies;
  `enroll_cleanup` (bounded 24h stale-pending and expired-challenge cleanup,
  also called by the hourly worker), `enroll_challenge_limit` (per-peer IP
  challenge burst limit), `enroll_challenge_create` (challenge issue),
  `enroll_keyless_failure_limit` (per-peer IP invalid-attempt limit),
  `enroll_keyless` (fresh challenge validation, post-proof per-identity limit,
  one-time origin/identity-bound challenge consumption, atomic pending
  cap/coalescing, approved credential issue reusing the same agent, rejected
  preservation),
  `enrollments_list` (cleanup + offset pagination), `enrollment_approve`,
  `enrollment_reject`, `registration_key_package` (active key metadata with
  permission/org validation and invalid-key semantics), and defensive
  `process_observations` normalization of non-array identifiers before the
  base matcher.
- **055 `agent_inventory_status_links`**: TMS #352. Replaces
  `agent_list_json` with `latest_inventory_state/error_code/request_at`,
  `agent_detail` with `latest_inventory_request` and
  `latest_successful_inventory_request` (state/time/error/result and a
  snapshot link resolved only for a succeeded request from its
  `result.sample_id` within the same org/agent, including unchanged-state
  dedup receipts), current `latest_inventory_linked_assets` and
  `latest_inventory_discovered` shown separately from the concrete request,
  and `agent_history` with request kind/state/reason/error context. API-only;
  no tables or stored data rewritten.
- **051 `agent_unsigned_artifacts`**: TMS #300 revised 27.12.2026. Removes
  publisher signing columns/functions from `artifact_releases`,
  `artifact_release_json`, `artifact_sync` and `request_payload_valid`,
  updates `artifact_for_update`, clears derived artifact rows for re-sync of
  the unsigned embedded catalog and drops `key_id`/`signature`. Existing
  agents, credentials, snapshots, requests and Inventory data are preserved;
  normal inventory/config works without update payload changes and old update
  payloads with `key_id`/`signature` are rejected/require recreation.
- **050 `inventory_identity_review_fixes`**: TMS #296 review e734499.
  Recalculates conflict flags for all remaining cards in old/new identity
  groups atomically after serial/inventory/type/manufacturer/organization
  corrections with recursion-safe guard triggers; backfills legacy missing
  manufacturer/component_type from confirmed active observation links and
  stored facts without overwriting manual values or creating duplicates.
- **049 `inventory_identity_uniqueness`**: TMS #296. Adds Inventory
  `manufacturer`, `component_type`, `serial_conflict`, `inventory_conflict`,
  partial unique indexes and a locking identity trigger; flags legacy
  duplicates for standard editing; applies the same type/manufacturer
  compatibility to agent matching, primary intake, suggestion confirmation
  and serial-less multiplicity groups; blocks removal proposals for disputed
  cards until conflict resolution.
- **047 `agent_composition_reconciliation`**: owner clarification 26.12.
  Adds `inventory_suggestions(id, org_id, system_observation_id,
  component_observation_id, operation 'install_asset|move_component|
  accept_component|remove_component', asset_id, source_host_id,
  target_host_id, reason_key, status 'suggested|confirmed|rejected|stale',
  details, version, timestamps, resolved_by)`, RLS deny and API
  list/resolve. Reconciler runs after snapshots and matches: existing host
  binding by strong IDs; standalone/other-PC component proposals; stock match
  stays with existing stock suggestion (confirmed extract+install); unknown
  component proposes accounting acceptance; missing child proposes dismount to
  warehouse, suppressed/deduplicated when another PC observes the component and
  proposes move. Confirmation calls existing `mirv_inv.lifecycle` /
  `stock_write` / `primary_inventory`, rechecks source, destination,
  identifiers, facts and current versions, stales on mismatch and records
  audit; repeated snapshots update in place or stale withdrawn bases.
- `observations(id, org_id, agent_id, snapshot_id, last_snapshot_id,
  identity_key, entity_kind, facts jsonb,
  match_state 'unmatched|matched|ambiguous|conflict|ignored', manual_action
  '',linked,created,ignored,unlinked, primary_adopted_at, first_seen_at, last_seen_at, version)`;
  normalized facts only, no automatic Inventory writes. `snapshot_id` keeps
  the first snapshot, `last_snapshot_id` tracks the latest changed snapshot;
  agent observations reuse identity per system/component. `observation_identifiers(observation_id,
  org_id, kind, value_normalized, strength 'strong|weak', source_key,
  UNIQUE(observation_id,kind,value_normalized,strength))`;
  `observation_assets(id, org_id, observation_id, asset_id, match_type
  'auto_strong|manual', evidence jsonb, created_by, created_at, removed_at,
  UNIQUE active match per observation)`; asset references are nullable and
  validated live in the same org; Inventory trigger clears matches on
  archive/transfer/disposition/delete.
- `discrepancies(id, org_id, observation_id, asset_id, snapshot_id, kind,
  severity, details jsonb, status 'open|acknowledged|ignored', version,
  timestamps, resolved_by)`, `stock_suggestions(id, org_id,
  observation_id, serial_normalized, candidate_asset_id/stock_item_id,
  status 'suggested|confirmed|rejected|stale', version, timestamps,
  resolved_by)` and `inventory_suggestions(...)` above. None has cascading
  deletes into Inventory; asset references are nullable.
- `agent_policies(org_id PRIMARY KEY, auto_create_unrecorded boolean default
  false, retention_days integer default 365 check 1..3650, version,
  updated_by/at)`; `retention_days` is retained for API compatibility but
  no longer deletes snapshot history.
- `artifact_releases(version, artifact, os, arch, sha256, size_bytes,
  min_version, manifest_sha256, published_at, PRIMARY KEY (version, artifact))`
  loaded from the embedded unsigned manifest (migration 051); no publisher key.
- `enrollments(id, identity_digest bytea UNIQUE, public_key bytea, hostname,
  os, arch, agent_version, capabilities jsonb, status pending|approved|rejected,
  org_id, agent_id, decided_by, decided_at, created_at, updated_at,
  last_request_at)` and `enroll_challenges(id, identity_digest,
  challenge_digest UNIQUE, origin, expires_at, used_at, created_at)`
  (migration 054): pending/approved/rejected check invariants, forced RLS
  deny policies, no plaintext credentials; keyless identity digest is SHA-256
  of the Ed25519 public key, challenges are stored hashed with identity and
  origin, and all operations go through SECURITY DEFINER functions.

Roles, RLS and SECURITY DEFINER:

- `REVOKE ALL ON SCHEMA mirv_agent FROM PUBLIC`; grant USAGE only to
  `mirv_runtime`; no direct table/sequence grants to `mirv_runtime`.
- Every table has `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`
  with fail-closed organization/agent policies using transaction-local
  context (`mirv.org_id()`, `mirv.actor_id()`, agent context set only by
  verified functions/middleware); direct runtime SELECT/INSERT/UPDATE/DELETE
  cannot bypass them. Application role is non-owner and non-BYPASSRLS.
- All operations are `SECURITY DEFINER` functions owned by the migration
  owner, `SET search_path=pg_catalog`, fully qualified names, `REVOKE ALL
  FROM PUBLIC`, `GRANT EXECUTE` only to `mirv_runtime`. Functions validate
  session/credential identity, active org/agent/key, role, versions,
  request keys and all payload fields; `pg_advisory_xact_lock(736420111)` is
  shared with organization lifecycle where applicable. Scheduler uses its own
  fixed advisory lock and idempotent inserts.
- Audit before or atomically with delivery of secrets/mutations; persist
  digest only; never log secret values or full payloads. Backups contain
  hashed keys/credentials and compressed snapshots, not plaintext agent
  credentials; restore/upgrade tests verify nonempty agent data.

Organization lifecycle:

- Archive: block enrollments and agent API with `organization_archived`,
  stop materializing schedules and cancel/reject new requests; existing
  credentials/keys stay for possible restore, no data deleted. Restore
  resumes after revalidation.
- Purge (archive first; exact confirmation and owner check per ADR 0014):
  revoke all registration keys/credentials, remove operational agent rows
  transactionally. Detach and delete both apply the agent module handler;
  agent registrations/observations are not detachable accounting cards and
  cannot operate without their fixed organization, so their operational rows
  (keys, credentials, agents, groups, schedules, requests, snapshots,
  observations, matches, discrepancies, suggestions) are removed; Inventory
  assets remain governed by their own detach/delete handler and are never
  cascaded from agent rows. Minimal audit and request tombstones remain.
  Delete additionally removes any residual private agent audit details while
  preserving minimal audit. Both modes tested with non-empty data; external
  MirvMon/TMS/BackupHub/Vault objects are untouched.

## 9. ACL model

- Agent credential: scoped to one `agent_id` + fixed `org_id`; only its own
  enroll result, config/requests, snapshots, diagnostics and update downloads.
  Cannot list other agents, assets, stock, Vault, Runbooks, MCP or OAuth.
  Middleware binds the credential only on `/api/v1/mirv-agent/*`; cookie or
  CSRF on that prefix is ignored/rejected and Bearer on admin/other prefixes
  is rejected.
- Admin browser session: existing membership roles. Owner/admin/editor write
  organizations' agents/keys/groups/schedules/requests/discovered/import;
  viewer read. Instance admin only creates/manages instance-scope keys and
  global schedules, never gains org asset/agent access implicitly.
- Key scopes: org key bound to one org and optional directory bindings;
  instance key requires explicit active org on enrollment (or fixed org
  binding) and is created only by instance admin. Key cannot enroll outside
  its org/binding; revoked/expired/exhausted keys fail closed.
- MCP: token organization scope ∩ live membership role; explicit `org_id` on
  every call; no secret/credential values; no key creation/rotation; read
  tools return metadata only; all calls audited. Existing MCP tokens cannot
  become agent credentials or browser sessions.
- Negative tests required: cross-tenant list/detail/snapshot/discovered,
  wrong agent_id credential, revoked/expired key/credential, archived org,
  removed membership, cookie/CSRF on agent API, Bearer on admin/MCP,
  directory binding from another org, import into read-only org, and
  auto-create transaction concurrency.

## 10. Threat model

| Threat | Assets at risk | Mitigations / verification |
|---|---|---|
| Stolen agent credential | own agent requests/snapshots, metadata | 256-bit secret stored only as SHA-256; owner-only file ACL (0600/Windows ACL); rotation/revocation, archive blocks API; agent cannot access Vault/Runbooks/other agents/orgs; TLS; no logging; negative tests. |
| Leaked registration key | new enrollments into target org | Shown once, digest only, org/instance binding, expiry/max uses/revocation, directory/org validation, rate limit by IP/key, audit, secret not in GET URLs/logs. |
| Replay/impostor enrollment or request result | agent identity, request state | TLS origin check, nonce in enroll, digest lookup, request state machine with UUID idempotency, idempotent sample_id/result hash, audit. |
| Compromised update channel / malicious binary | all hosts running agent | Configured server is trust source over verified TLS; same-origin download, size/SHA-256/platform/version checks, immutable embedded catalog, atomic install + `.previous` rollback, privileged helper revalidates; tests bad hash/size/version/rollback. Server compromise risk for updates accepted by owner (no publisher PKI). |
| Cross-tenant or ACL bypass | other org data/assets/keys | Separate middleware prefixes, explicit org scope, composite integrity checks, RLS forced, SECURITY DEFINER fixed search_path, no direct runtime grants, live membership checks, MCP scope ∩ role, negative API/DB tests. |
| Host privilege escalation / arbitrary execution | host, data | Fixed request set/no shell, bounded collectors/timeouts, daemon runs unprivileged except narrow update helper which revalidates manifest/staged file/version; no local listener; diagnostics fixed safe fields; no arbitrary paths. |
| Sensitive data leakage in snapshots/logs | secrets, documents, license keys, PII | Allowlisted collectors, explicit exclusion list, redaction, strict schema/size limits, gzip storage, no license keys/process command lines/arbitrary files; logs/config never contain credential; snapshots not in MCP secret surfaces; backup access controlled. |
| Availability abuse / queue flooding | server, agent disk, DB | Rate limits enroll/poll/snapshot/import, fixed payload/size limits, pending coalescing/cancel, active-request cap, scheduler advisory lock/idempotent unique keys, jitter, bounded backoff <= 5 min, request/rate-limit cleanup (snapshot history permanent). |
| Compromised MIRV server | inventory metadata, integration keys, update distribution | Agent has no Vault/Runbooks access; fixed requests limit host action; server DB secrets hashed; root/backups protected. Residual (accepted by owner 27.12.2026): server compromise can read snapshots/requests for its org scope and distribute updates; no publisher signature boundary. |
| MirvMon/namespace collision | joint host operation | Distinct names/paths/services/packages/ports/API/schema/keys; no runtime or remote activation; joint-install test required. |
| Offline snapshot loss/corruption | current snapshot | The agent stores only the single actual snapshot (one snapshot envelope in `queue.json`), replaced atomically via rename (0600, fsync); the commit point is the atomic rename: pre-commit failures preserve the previous snapshot on disk and in memory, while post-commit directory-sync warnings are applied to memory and reported so Store/lastCollection/config/enroll/update/health/CLI never hide `CommittedError` or diverge from disk. Diagnostics are safe (redacted, no secrets) and never claim durability when post-rename sync failed. Legacy FIFO `queue.json` JSON arrays are migrated atomically to the newest valid snapshot (empty array to an empty store; corrupt/oversized input is rejected unchanged); no quantity limit and no quarantine. Pending delivery never blocks a due/forced collection: a new snapshot replaces the pending one and multi-day offline recovery delivers only the latest actual snapshot. Redelivery repeats the current snapshot while the server is unreachable and never creates duplicates by sample_id (idempotent update). Confirmed acceptance is persisted in `snapshot-delivery.json` keyed by sample_id and content digest, so a delivered snapshot is not uploaded again after restart while an undelivered one is redelivered with the same sample_id; a crash before the delivery record is written safely falls back to redelivery. Mandatory `Once(require_delivery)` succeeds only after a confirmed acceptance, not on permanent/local-limit rejection or failed inventory request. last collection time is persisted before memory updates in `last-collection.json`; negotiated snapshot/result limits are enforced locally; health file no secrets. |
| Resource exhaustion via large/weird snapshots | server/DB | Server-side schema/size/string/array limits, 4 MiB JSON cap, compression bomb checks (uncompressed/gzip limits), gzip safe, rate limit, 413/422, bounded recursion, SQL parameterization. |

Residual risks documented: server compromise can read inventory observations
for its permitted organizations; host compromise can read its own
snapshot/credential until revoked; hardware loss loses the local store
contents (the current snapshot and last collection time are rewritten on
the next collection).
offline validation of revoked credentials is not possible, so revoked
credentials fail on next server contact. No claim of zero-knowledge or
hardware attestation.

## 11. UX gate and production screens

`prototype/agent/` is the standalone synthetic-data prototype opened locally;
it never calls the server or persists. It remains the approved visual/UX
record and includes the #222 discovered-device/matching/stock design screens;
the #380 PC workflow is a corrective usability change verified directly in
the production UI (`web/agent-pc-smoke.mjs`) and operator guide: system-centric
list, full-page adoption form, readable configuration/peripherals, Settings
policies and asset agent context. The prototype remains the #222 baseline. The production Agent
workspace in `web/` (section 5.8) implements agents, registration keys,
installation, agent card with changed-state history/raw snapshot
viewer/download, schedules, addressed requests, offline JSON import and
discovered-device/matching, discrepancy and stock-suggestion screens; the
snapshot-retention control is removed per owner decision 25.12 (history is
permanent). Production feature
work follows the verified prototype rules:

- Agents list with local organization filter defaulting to All accessible
  organizations, status/OS/group/search filters, empty/loading/error states,
  agent card with status, history, snapshots, schedule inheritance,
  manual inventory, diagnostics, rotate/revoke.
- Registration keys: instance/org scope, label, bindings, expiry/never,
  max uses, create dialog, one-time secret + generated install commands,
  revoke confirmation, metadata-only list.
- Installation: Linux shell/DEB/RPM and Windows EXE/MSI/PowerShell command
  templates with URL/key/org bindings, secret warning, copy affordance.
- Agent card, schedules (global/org/group/individual, inheritance and
  override, simple interval/time and CRON, timezone, jitter, enabled),
  request queue (bulk run, cancel/status, history), discovered
  devices (candidate/ambiguous/manual match, create explicit asset, ignore,
  discrepancies, stock suggestions, optional auto-create policy; the old
  prototype retention field is superseded by permanent changed-state
  history), offline JSON import (organization write scope, preview, validation
  warnings/errors, duplicate detection, candidate matches, commit/idempotent
  result).
- Desktop/mobile, light/dark, keyboard focus/Escape/modal semantics, WCAG AA
  targets, non-color-only statuses, RU/EN, one heading and at most one back
  control/breadcrumb, no global organization selector, empty/loading/error
  states verified before feature implementation.

Run checks from the repository root:
```sh
node --check prototype/agent/agent.js
node tests/mirv-agent-schema-smoke.mjs
node tests/agent-prototype-smoke.mjs
```

## 12. Verification plan

Stage 2 server checks are automated by `tests/agent-smoke.py`,
`tests/schema-smoke.sh`, `tests/org-upgrade-smoke.sh`,
`tests/restore-smoke.sh` and `tests/compose-smoke.sh`. Stage 10 (TMS #225)
and the revised TMS #300 verification are recorded in
[agent-verification.md](agent-verification.md); automated agent, installer,
unsigned update and available Linux/container checks are implemented, while
real target-OS runtime checks unavailable on tomas remain declared, not
confirmed, and are post-release owner tests (not a blocker for the 0.5.0
release decision). The list below is the verification coverage map.

- Go unit: strict config/atomic write/ACL with pre-commit and post-commit
  (including real-file-change) failure injection and legacy `queue_limit`
  compatibility; enrollment validation/expiry/revocation/binding/rate limit;
  TLS/redirect/timeout/proxy/User-Agent; single-snapshot replacement with
  injected disk write/remove failures and legacy FIFO migration; pending
  delivery not blocking due collection, multi-day offline/restart recovery
  delivering only the latest snapshot; persisted delivery state across
  restart/crash and replacement, redelivery of the same sample_id, no upload
  of a confirmed snapshot after restart; mandatory Once rejecting permanent
  rejection, local limit and failed inventory request; redelivery/duplicate
  receipt without duplicate sample_id or second collection for one scheduled
  request; persisted last collection and failure consistency including
  committed warnings (config/enroll/update/health/CLI pre/post-commit
  reopen); upload receipt sample_id mismatch/foreign UUID unconfirmed;
  negotiated snapshot/result limits at and over bounds; request
  create/coalesce/cancel/result/dedup after restart; collectors on synthetic
  fixtures (SMBIOS/DIMM/disk/GPU/NIC/EDID/software/virtualization/placeholders/
  redaction) plus real timeout/cancellation/child-process/bounded-directory
  tests; schema v1/golden/limits; snapshot state-hash normalization
  (path-scoped service fields, observed IPs, boot time, diagnostics and
  unordered collections normalized; OS/package install dates, hardware/software
  changes and unknown fields change hash; A-B-A); offline collect/import;
  SHA-256/size/platform/version checks and rollback; worker-isolated real blocking/timeout and
  repeated-cancellation leak checks, output bounds, strict snapshot
  validation, degraded-state blocking and recovery; update awaiting_restart
  crash/restart reconciliation and mismatch diagnosis; registry partial-EOF
  bounded enumeration.
- PostgreSQL integration (isolated PostgreSQL 17/Compose): migrations 035+
  upgrade from v0.4.0-rc.2 and v0.5.0 (schema 51 to 53 with populated
  Inventory/stock/Runbooks attachments/agent data, repeated migration, restart
  and MCP reads), checksum/replay (036 unchanged, 040 additive),
  RLS/SECURITY DEFINER grants, cross-tenant/wrong agent/expired/revoked/
  cookie/CSRF negatives, archive/purge detach and delete,
  requests/schedules interval/time/cron no-catch-up, offline coalescing over
  repeated ticks/short intervals, future-occurrence preservation,
  cron/date/timezone/DOM-DOW-OR/DST-gap-overlap/rare-date checks, shared
  Go/PostgreSQL jitter vector, request lifecycle/result/cancel replay,
  deterministic jitter/idempotency/unique dedup and storm prevention with
  injected clock,
  10k-agent scheduler load regression within the worker timeout, effective
  schedule-change stale cancellation/events with unsafe-state blocking and
  manual preservation on a mixed moderate fleet with accumulated history,
  snapshot compression/state-change history (first/unchanged with different
  UUID/time/service fields/real change/return to previous/unchanged replay
  before and after a changed state/same-sample conflict/compact receipt
  lookup/cleanup preservation/purge tombstone/archive/permanent
  no-time-deletion/ACL), matching strong/weak/conflict/reinstall/
  duplicates/races/manual resolution/disappearance history/stock confirm
  lifecycle replay/ACL/transfer/purge and five empty-organization PCs with
  zero warehouse (primary host+component intake, replay/reinstall dedup, no
  stock movements, later discrepancy and standard lifecycle disassembly)
  (`tests/agent-matching-smoke.py` in `tests/compose-smoke.sh`), no automatic
  Inventory changes, backup/restore with non-empty agent data.
- System/e2e: Linux DEB/RPM/shell install-upgrade-uninstall in isolated
  VM/container (`tests/agent-installer-smoke.sh` covers binary/DEB/RPM with
  unsigned catalogs, malformed/checksum negatives, preseed 0600, service user,
  first snapshot, unsigned self-update/rollback backup, preserve/revoke
  uninstall and MirvMon path/service coexistence); release smoke covers all 11
  artifacts, exact image serving and install from built catalog; Windows
  MSI/EXE/legacy build and PowerShell script parse/selection compile/package
  checks, with real Windows MSI/EXE silent install/service/update/rollback
  marked declared, not confirmed until post-release owner tests (not a blocker
  for the v0.5.0 release per TMS #225);
  joint install with MirvMon Agent on one host;
  server outage redelivery of the current snapshot without duplicates; first
  snapshot after enroll; bulk request/cancel; rotate/revoke; unsigned
  update good/bad; rollback; offline JSON import; matching/manual resolve/
  stock suggestions (#222); browser checks in both themes/locales/
  mobile/keyboard (`web/agents-smoke.mjs` in `tests/compose-smoke.sh`,
  Chromium and Firefox when `MIRV_FIREFOX_SMOKE=1`).
- Documentation/release: install/operations/restore docs in
  [agent-operations.md](agent-operations.md), examples in
  [`agent/examples/`](../agent/examples/README.md), architecture/ADR updates,
  verification report [agent-verification.md](agent-verification.md), threat
  model review and explicit owner approval; no release or production change
  without owner permission; preview release workflow is manual
  (`workflow_dispatch`) and branch pushes do not publish releases.

## 13. Operator documentation, examples and release gate

- Installation, operation, backup/restore, upgrade, update/rollback and
  troubleshooting are documented in
  [agent-operations.md](agent-operations.md).
- Validated configuration and bootstrap examples are in
  [`agent/examples/`](../agent/examples/README.md) and guarded by
  `agent/examples/examples_test.go`.
- The stage 10 verification matrix, available-environment results, AC
  checklist and explicitly unverified scenarios are in
  [agent-verification.md](agent-verification.md).
- Release publication (tags/images/GitHub release) is permitted only after
  explicit owner approval. The manual `workflow_dispatch` release workflow
  builds all 11 artifacts, embeds the unsigned manifest/catalog and installers
  in the image, verifies the exact published image and publishes without
  publisher keys or GitHub signing secrets; branch pushes and ordinary CI
  runs never publish a release. `v0.5.2`–`v0.5.5` were published on
  30.12.2026; the schema-59 `v0.5.6` work requires the same owner approval,
  independent review and green CI on the exact commit.
