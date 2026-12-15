# Architecture baseline (approved direction)

## Boundaries
Modular Go application with embedded React/TypeScript/Vite UI, PostgreSQL (pgx/sqlc planned; embedded SQL migrations (ADR 0013)), FTS/pg_trgm, local persistent attachments, optional S3 later. Modules: identity, organizations, runbooks, inventory, relations, integrations, search, audit. No cross-application database reads. MirvMon owns metrics, TMS tasks, BackupHub backups, ChimePort notifications, M.I.R.V. owns its Vault secrets and identity; external providers are optional. Local functionality survives external outages.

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
Existing MirvMon Go agent only, in own repository. Inventory module disabled by default after upgrade; capability inventory_v1. Independent endpoints, credentials, schedules, queues, errors and three modes: monitoring only, inventory only, both. Separate enrollment, no mandatory MirvMon server. First inventory on enrollment, daily default. No arbitrary command execution. Unknown collector facts not zero; least privilege, bounded collectors, old OS tests.

Remote activation: explicitly pair trusted instances with narrowly scoped org enrollment rights. Individual/bulk opt-in from MirvMon, per-agent short-lived single-use tickets bound to agent and target, delivered via existing authenticated configuration channel only to compatible agents. Local veto, TLS validation, no arbitrary redirects. Agent enrolls directly with MIRV for independent credentials; secure persistence, no credential logging, replay-safe enrollment, offline status and authorized ticket refresh. Match/create asset and authorized relation. Destination change requires re-enrollment. Single authority for signed binary updates. Test revocation, rollback, wrong tenant, independent failure and legacy clients.

Organization deletion: archive first; owner may explicitly purge with detach/delete disposition. Future Inventory and Runbooks must follow [ADR 0014](adr/0014-organization-purge.md), including restricted unassigned custody and reassignment.
