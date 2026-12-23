# Architecture baseline (approved direction)

## Boundaries
Modular Go application with embedded React/TypeScript/Vite UI, PostgreSQL (pgx/sqlc planned; embedded SQL migrations (ADR 0013)), FTS/pg_trgm, local persistent attachments, optional S3 later. Modules: identity, organizations, runbooks, inventory, relations, integrations, search, audit, and the independent Agent module (design stage, ADR 0021). No cross-application database reads. MirvMon owns metrics, TMS tasks, BackupHub backups, ChimePort notifications, M.I.R.V. owns its Vault secrets and identity; external providers are optional. MirvMon is not integrated with M.I.R.V. and its runtime is not shared. Local functionality survives external outages.

## Identity
Built-in local identity and OIDC provider using a maintained library; external IdPs optional. Local emergency login independent of OIDC. External identities bound by issuer+subject. Explicit membership and permissions, tenant-scoped service queries plus PostgreSQL RLS with non-bypass application role and transaction-local tenant context. Negative tests cover search, files, exports, audit, API/MCP. Argon2id, rate limits, MFA design. Protect integration credentials separately; never return credentials through MCP.

## Assets
One organization, one asset or one note is sufficient to start. Unknown facts legitimate. Stable UUID; typed common columns and validated JSONB for type-specific attributes. Locations, contacts, purchase, warranty, identifiers, ownership periods, component installation periods, stock lots, software observations and license entitlements. Independent operating state, technical condition, obsolescence, accounting status and physical disposal. Archive, do not erase history. Dismantling closes installation periods and archives parent; selected components optionally enter stock; no compulsory record for every part. Respect organization accounting/disposal rules. Cross-org transfer requires rights in both scopes; old owner's private docs/secrets not automatically exposed.

Observed facts distinct from manually maintained accounting fields. Timestamped versioned snapshots, deduplication, partial/failed observation not proof of removal. Stable hardware identifiers and confidence matching, ambiguous clones/reinstalls reviewed. Never merge solely on IP, MAC or hostname.

## Runbooks
Canonical Markdown, Milkdown candidate, CodeMirror source, GFM, Mermaid, attachments, immutable revisions, optimistic concurrency, templates, tags, scoped FTS and open export. Restore creates new revision. Round-trip fidelity test before final editor choice. Sanitize HTML, isolate Mermaid, enforce attachment authorization. No secret values; warn about likely accidental secrets.

## Relations
Stable key = system instance UUID + object type + immutable object ID. One typed edge with reverse index, uniqueness and audit. Both endpoints independently authorized; external permission verification fails closed, including metadata/edge existence. Network failure does not delete edge. Vault links open authorized in-app disclosure without embedding values. Integrated Vault and OIDC per ADR 0018, external providers optional.

## Vault
Integrated encrypted KV, organization keys wrapped by a separately provisioned root key, independent record permissions and reveal audit. Server process is trusted; no zero-knowledge claim. See [ADR 0018](adr/0018-integrated-vault-oidc.md) and the [Vault implementation and operations contract](vault.md).

## API
REST /api/v1, OpenAPI 3.1; MCP Streamable HTTP. Common application service authorization. Paginate and scope every call. request_key scoped by actor/tenant/operation with payload hash; conflict on changed replay; atomic audit. ETag/revision edits. OAuth authorization code+PKCE, discovery, audience-bound scopes, DCR compatibility, evaluate CIMD; restricted revocable Bearer local tokens. No secret content tools. Actual ChatGPT/local client tests required.

## Agent
MIRV Agent is an independent product in this repository (`agent/`, separate Go module/binary `mirv-agent`, own services/installers/namespaces), specified by [ADR 0021](adr/0021-mirv-agent.md) and [docs/agent.md](agent.md). MirvMon is only a source-code donor under MIT; remote activation through MirvMon and any MirvMon integration are explicitly excluded. Both agents may coexist on one host only as disjoint products with separate packages, services, directories, keys and API routes.

Independent API namespaces: agent Bearer API `/api/v1/mirv-agent/*`, browser admin API `/api/v1/agents/*`, read-only signed installers/artifacts `/api/v1/mirv-agent/artifacts/*`. New private schema `mirv_agent` (migrations 035+, forward-only) uses `SECURITY DEFINER` functions, forced RLS, append-only audit and ADR 0014 organization lifecycle semantics. No new service, broker or search server.

Windows legacy build is mandatory (baseline audited from MirvMon v0.10.2 sources/CI in [docs/agent.md §1.1](agent.md#11-verified-mirvmon-v0102-donor-baseline-sources-and-ci); MIRV toolchain and target-OS runtime checks still required before implementation/release); Linux amd64/arm64 use DEB, RPM and universal shell installer. Registration keys are instance/org scoped and credentials individual; secrets are shown once and stored hashed. Schedules support simple interval/time plus CRON with jitter and individual > group > org > global precedence; retention defaults to 365 days and is configurable. Newly observed devices are candidates by default; auto-create is optional and creates only unrecorded cards. Observed state is separate from accounting Inventory state; matching uses strong hardware identifiers, weak signals require review, and no automatic disposal/movement/stock changes occur. Offline collection produces the same versioned JSON Schema v1 (golden fixtures in `tests/fixtures/mirv-agent/`) and imports with preview/idempotency without installing an agent.

Updates are Ed25519-signed only with verification, atomic install and rollback; signing private keys are never on the server or agent. MCP agent management in v1 uses the authorized service layer, explicit tenant scope, ACL and audit, never exposes secrets or credentials. Agent control uses server-addressed `inventory`, `config`, `diagnostics` and `update` requests (`pending|running|succeeded|failed|canceled`) delivered by polling; there is no lease, renewal or universal command journal. The UX prototype in `prototype/agent/` is verified before feature implementation. The server foundation (migrations 035–042, admin/agent/MCP API, artifact metadata and worker) and the agent module are implemented; published installers, signed update releases and any release remain future work and require owner approval.

Organization deletion: archive first; owner may explicitly purge with detach/delete disposition. Future Inventory and Runbooks must follow [ADR 0014](adr/0014-organization-purge.md), including restricted unassigned custody and reassignment.
