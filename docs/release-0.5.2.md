# M.I.R.V. 0.5.2 — installation, registration and inventory results (release notes)

Status: prepared for patch release `v0.5.2` from `main`; **not published yet**.
`v0.5.1` (tag `v0.5.1`, schema 53, published 2026-12-29) remains the latest
published release until the exact release commit passes green CI and
independent review. Publication requires explicit owner approval and the
manual `Release` workflow on `main` with `operation=publish` and an explicit
`min_version`; branch pushes never publish releases. This is a development
release, not a production-readiness guarantee.

## Fixes and changes

- **Agent installation page and ready configured packages.** The install page
  now offers direct downloads of preconfigured packages for Linux (DEB/RPM,
  amd64/arm64) and Windows (EXE with modern + legacy payload, modern/legacy
  MSI). The configured MIRV server patches its embedded bootstrap into each
  package at download time: the server URL is always embedded, and a
  registration key is embedded only for the optional automatic-registration
  mode. Keys are accepted only in an authenticated `POST` body, never in a
  URL, response headers, logs or shared cache (`Cache-Control: no-store`);
  the public keyless links contain no secret. Windows EXE/MSI install without
  console windows or parameter questions (normal elevation remains), and
  Linux `apt install ./agent.deb` / package-manager installation starts and
  enables the service automatically. Shell/PowerShell commands remain extra
  options. Update manifest signature/integrity checks are unchanged; packages
  still carry the same release artifacts.
- **Keyless registration with administrator approval (default).** A keyless
  install generates a persistent Ed25519 host identity in protected local
  state, obtains a 120-second single-use server challenge bound to the public
  key and server origin, and registers into a pending approval queue. Public
  keys must use the canonical Ed25519 encoding and must not be small-order or
  identity points; non-canonical encodings and small-order/identity points are
  rejected at challenge and enrollment
  before signature verification so weak keys cannot produce accepted forged
  signatures. The signature covers the challenge, origin, all identity fields
  and capabilities using length-prefixed canonical encoding. Challenge expiry and
  one-time consumption happen atomically in the same transaction as
  enrollment/credential issuance; replay (including after approval), expiry,
  foreign challenges and tampered fields fail without changing data or
  rotating credentials. A lost response can retry with a new challenge while
  preserving the same `agent_id`. The agent has no API access, data access or
  inventory mutation capability until an administrator chooses an
  organization and approves it; rejected identities remain terminal.
  Registration is rate-limited: unauthenticated challenge creation (240 per
  60 s per client) and invalid keyless attempts (60 per 15 min per client) are
  limited by the client IP without consuming a foreign identity's quota. The
  TCP peer is used by default and forwarding headers are ignored; only peers
  explicitly listed in `MIRV_TRUSTED_PROXIES` may supply a validated
  `X-Forwarded-For` chain, with strict IP/CIDR parsing, right-to-left trusted
  hop handling, and safe peer fallback (other headers always ignored). The
  per-identity enrollment limit (240 valid signed attempts per 15 min) is
  applied only after a valid Ed25519 signature and a fresh unused challenge,
  and replay consumes no identity quota. Limits support several agents behind
  one NAT/trusted proxy, including pending-polling agents, while direct access
  remains loopback/firewalled. A temporary `429 rate_limited` during first
  keyless challenge/enrollment (or later polling) preserves protected
  `pending-enrollment.json` with the same persistent identity and bounded
  `retry_at` from Retry-After (1 s–5 min; invalid/missing defaults to 30 s),
  consumes the bootstrap, starts the normal service and retries automatically
  (including after restart); rejected/invalid configuration stays terminal.
  Pending entries coalesce
  by identity, the 500-entry queue cap/insert is atomic under the existing
  advisory lock, and pending entries expire after 24 hours without activity
  (`last_request_at`) while approved/rejected records are retained. On
  approval the server issues
  an individual credential bound to the chosen organization and creates the
  normal inventory request; repeated signed polls reuse the same agent and
  only replace the credential. The existing registration-key mode remains as
  optional automatic registration into the configured organization; the key
  is bootstrap-only and is not needed after the first enrollment and is not
  retained in the generated config, URL or logs. Existing PC matching and
  component conflict/dedup logic is reused unchanged.
- **Installation UI cleanup and existing-key reuse.** The main install page
  no longer shows the raw artifact table, manifest link, SHA-256, byte sizes
  or the confusing retry button. It shows version, platform, registration
  mode (pending approval or automatic), clear download links and short
  Linux/Windows instructions. After reload an administrator can enter a
  previously saved active key in a password input (not stored in browser
  storage or URL) and download configured packages through the same
  authenticated POST. Organization keys resolve their bound organization;
  unbound instance keys require an explicit organization selection; invalid,
  revoked, expired, exhausted and organization-mismatched keys are rejected
  without leaking the secret. Keyless pending mode remains the default.
- **Inventory request failure fix (v0.5.1 regression).** A real Linux amd64
  host failed its first inventory: the server serialized observations with a
  `nil` Go slice as `"identifiers": null` for a component with facts but no
  identifiers; PostgreSQL correctly rejected the non-array value and rolled
  back the snapshot transaction, leaving no snapshot and no last-inventory
  time while the agent reported `snapshot_rejected`. The server now always
  encodes identifier arrays as JSON arrays and defensively normalizes
  non-array identifiers in SQL; the full real snapshot path and manual
  inventory requests are covered end-to-end.
- **Readable inventory results and history.** The agent card shows the latest
  inventory request state, time, human-readable error reason, and a snapshot
  link resolved only from that succeeded request’s `result.sample_id` within
  the same agent/org (including unchanged-state dedup receipts). Failed or
  pending requests never borrow a previous snapshot; the last successful
  inventory is shown separately. Current linked assets/discovered devices
  come from the latest stored snapshot in a separate block when historical
  per-request binding is unavailable. Connection status is explicitly
  separate from inventory success. Request state/kind/reason/error labels and
  agent history are localized in RU/EN instead of raw event/error codes; the
  requests page uses the same readable labels. The API exposes
  `latest_inventory_request`, `latest_successful_inventory_request`,
  `latest_inventory_linked_assets` and `latest_inventory_discovered` alongside
  the existing snapshot/history data. The pending approval queue has its own
  pagination independent of the registered agents list.
- **Upgrade compatibility.** Server schema is 55. Migrations 054–055 are
  additive: 054 adds keyless enrollments/challenges/functions, pending TTL
  cleanup, package key metadata validation and observation normalization; 055
  adds request-specific snapshot resolution and last-successful/current
  result fields with no table rewrites. Upgrades from
  published `v0.5.1` (schema 53) and `v0.5.0` (schema 51) preserve agents,
  credentials, snapshots, registration keys, Inventory/stock/Runbooks data
  and audit; existing agent credentials keep working. `v0.5.2` artifacts are
  compatible with installed `0.5.0`/`0.5.1` agents (recommended release
  workflow input `min_version=0.5.0`), so the configured-server self-update
  path preserves config/credentials and `.previous` rollback.

## Verification

- `tests/agent-install-packages-smoke.sh` against the release image: install
  options, all keyless/auto package downloads and `no-store` headers; EXE/MSI
  extraction confirms embedded server URL and optional key; arm64 DEB/RPM
  metadata/bootstrap; real Debian container installs for keyless DEB (pending
  service state, admin approval, first inventory and manual inventory),
  automatic-key DEB (immediate enrollment, key absent from config/logs/args,
  inventory) and keyless RPM (pending, approval, inventory, service/config
  permissions); Windows EXE/MSI runtime is not available on `tomas`.
- `tests/agent-smoke.py`: keyless challenge flow, replay before/after
  approval, parallel replay, signature-field tampering (including
  capabilities), foreign challenge, simulated lost-response retry with a new
  challenge preserving agent_id, revoked/rejected refusal, active credential
  preservation on replay, foreign-public-key challenge/invalid-signature
  attacks and replay flood with legitimate registration still succeeding
  afterwards, IP rate limits with spoofed forwarding headers ignored for an
  untrusted peer, pending
  queue/result linking tests (older snapshot, later delivery, unchanged
  content, pending/failed isolation, unlinked/other-agent samples, ACL and
  direct snapshot access), preservation of registration-key mode.
- `tests/schema-smoke.sh`: expired/replayed challenge rejection in SQL,
  pending TTL cleanup preserving approved/rejected records, stale identity
  re-registration, rejected identity non-revival, concurrent queue-cap
  enforcement near 500 pending entries, valid identity quota enforcement
  (240 allowed, 241st rejected) with replay not consuming attempts and two
  concurrent over-limit calls accepting exactly one.
- Ed25519 weak-key regression: Go tests verify strict canonical point decoding
  and rejection of all-zero, identity, non-canonical and known low-order public
  keys; `tests/agent-smoke.py` rejects weak keys at challenge/enroll with
  `400 invalid_input`; `tests/trusted-proxy-smoke.py` uses a deterministic
  valid canonical Ed25519 key with an invalid signature instead of a weak-key
  fixture.
- Trusted-proxy and retry regressions: Go tests cover strict
  `MIRV_TRUSTED_PROXIES` parsing, peer-only default, IPv4/IPv6, trusted
  chains, malformed headers, spoofed XFF/unused headers, first challenge/enroll
  429 persistence, bounded Retry-After parsing, repeated polling 429,
  restart-safe `retry_at` guard, same identity/one pending and terminal
  rejection. `tests/compose-smoke.sh` recreates the app behind an explicit
  trusted proxy and runs `tests/trusted-proxy-smoke.py` (client exhaustion
  isolation, IPv4/IPv6, chain/malformed fallback, enroll failure buckets).
  `tests/agent-install-packages-smoke.sh` adds a real Linux keyless DEB
  scenario where a full pending queue returns 429: pending state/service and
  retry_at survive restart, then automatic retry after Retry-After enrolls
  one pending identity, approval and first inventory succeed without
  duplicates.
- `web/agents-smoke.mjs`: pending-queue paging and processing beyond the
  first 100 entries when seeded by compose smoke, existing-key reuse after
  reload with split valid/invalid/revoked/exhausted/mismatch/unbound-instance
  checks, pending/failed vs last-successful snapshot UI and direct linked
  snapshot navigation (in addition to the existing UI/theme/RU-EN checks).
- `tests/agent-install-packages-smoke.sh`: package API validation for
  invalid/revoked/expired/exhausted keys, org mismatch, unbound instance
  `organization_required`, bound/org key resolution, no key in
  URL/filename/headers, and all configured packages/real Linux installs.
- `tests/agent-installer-smoke.sh`: updated MSI/EXE hidden properties and
  embedded-bootstrap presence, existing preseed binary/DEB/RPM, upgrade,
  `0.5.1 -> 0.5.2` agent self-update preserving config/credentials and
  `.previous` rollback, and update negative checks; Linux keyless/auto package
  installs are covered by the configured package smoke. Go tests and package
  smoke verify the NSIS installer CRC is recomputed after bootstrap patching
  (Windows runtime execution itself remains unverified on `tomas`).
- `tests/agent-release-smoke.sh`: `v0.5.2` release build with explicit
  `min_version=0.5.0`, exact image serving/install checks and configured
  package e2e.
- `tests/compose-smoke.sh` (Chromium locally, Firefox in CI) and
  `tests/org-upgrade-smoke.sh` with `MIRV_UPGRADE_FROM=v0.5.1` (published
  schema 53 to schema 55) plus existing `v0.5.0` (schema 51) and historical
  upgrade coverage; browser tests cover the pending approval queue, simplified
  install page, inventory status/error reasons and retry success, readable
  history, RU/EN, desktop/mobile, light/dark and keyboard. Local targeted
  `agents-smoke.mjs` also passed in Firefox.
- Agent Go unit/race/vet tests (Go 1.26.12 modern/Linux and Go 1.20.14 legacy
  cross-compile), server Go tests, frontend build and CI on the exact commit.

## Upgrade from 0.5.1

`v0.5.1` is schema 53; `v0.5.2` is schema 55. Before updating, retain a
PostgreSQL dump and separate protected Vault root-key backup, keep existing
volumes/passwords, and let the one-shot migration job complete before app
readiness. Migrations 054–055 add/replace `mirv_agent` functions and an
enrollment table without rewriting existing agent/Inventory/stock/Runbooks
data. Update the server image first so its embedded catalog serves `0.5.2`
artifacts, then use the normal configured-server request/update flow for
installed agents. Rollback is restoring the pre-upgrade dump with the
`v0.5.1` image and matching Vault key; do not downgrade in place.

Windows runtime installation/service checks and arm64 runtime installs remain
explicitly unverified on `tomas` (no Windows or arm64 host); package
structure, embedded bootstrap extraction, cross-compilation and static checks
are automated. Real target-OS checks remain post-release owner tests.

See [docs/agent.md](agent.md), [docs/agent-operations.md](agent-operations.md),
[docs/agent-verification.md](agent-verification.md),
[docs/deployment.md](deployment.md) and previous
[docs/release-0.5.1.md](release-0.5.1.md).
