# MCP integration — 0.5 server foundation

The official Go MCP SDK v1.9.1 provides a stateless Streamable HTTP endpoint
at the exact configured public origin plus /mcp. JSON responses and the
SDK's protocol negotiation support MCP clients without persistent server-side
sessions. The transport requires an integration credential on every request.
Origin, if present, must equal MIRV_PUBLIC_ORIGIN. No browser cookie or
general REST API authentication is accepted by the MCP adapter.

## Personal credentials

Settings → MCP → Personal tokens allows read or read/write access. Choose 0 for no expiration, or a positive lifetime in days up to the representable date. Select all accessible organizations, selected organizations, all except selected organizations, or none; access to standalone shared/restricted collections is independent. A token is shown only once; only its SHA-256 digest is stored. Revoke individually in Settings. Existing single-organization tokens retain their scope and expiry through migration.

Every request intersects the token scope with the current account, membership role and collection/document ACL. All/exclude scopes can automatically cover newly accessible organizations; include limits the grant to the selected IDs. Revoked or disabled credentials cannot be used. Legacy single-organization credentials retain the existing revocation behavior. A token cannot become a browser session or elevate account rights.

Available base tools (read): list_collections, search_documents, get_document, list_revisions, get_revision, list_organizations, list_directory. Inventory read tools are listed below.

Additional base write tools: create_collection, create_document, update_document, create_organization, rename_organization, create_directory_record, update_directory_record. Creation of organizations requires an instance administrator and all/exclude scope; rename requires current management permission and expected_name. Directory updates require current version, and writes require an idempotency request_key. Collection creation explicitly selects an organization or shared/restricted standalone scope. Detached collections are excluded. List/search enforce scope before pagination. No deletion, account management, ACL change or Vault values through MCP. Successful calls are audited without document text or credential material.

The database adapter creates a synthetic session only inside the same
transaction to reuse the existing Runbooks ACL checks; it is never returned
to a caller or committed to the session table. The lifecycle lock serializes
calls with membership, archive, credential revocation and document moves.
Existing direct runtime-table restrictions remain in force.


## OAuth authorization code flow

OAuth discovery is published at /.well-known/oauth-protected-resource/mcp
and /.well-known/oauth-authorization-server. The MCP challenge points to
protected resource metadata. The issuer is MIRV_PUBLIC_ORIGIN, and the exact
resource is MIRV_PUBLIC_ORIGIN + /mcp. The same origin must be used through
authorization and token exchange; OAuth credentials are bound to the resource.

Public OAuth clients register dynamically at POST /oauth/register using
token_endpoint_auth_method=none. Only authorization code + PKCE S256 and
refresh_token grants are supported. Redirect URIs are registered and matched
exactly; HTTPS (or numeric loopback HTTP) is required. Client metadata URLs
are never fetched. DCR is capped at 30 registrations per minute and 1,000
registered clients per instance. Client management/cleanup is future work.

GET /oauth/authorize displays the client name, exact redirect URI, resource,
scope and a list of eligible organizations. The user explicitly chooses an organization scope and whether standalone collections are included. A first-party navigation checks for an existing browser session when the initial cross-site opening withholds the Strict SameSite cookie. Only if the session is still unavailable is sign-in requested; the validated authorization request is preserved. The Strict session cookie is retained. The consent document uses strict-origin referrer policy so native same-origin form submissions carry the actual Origin without leaking the authorization query. POST consent requires the exact configured Origin and a session-bound cryptographic MAC. The validated callback uses no-referrer. The consent CSP permits the local form action and the exact registered callback origin, including the redirect after a form submission in Chromium. IPv6 literal callbacks use a separate no-referrer return document for native browser submissions because Chromium does not accept IPv6 literals as CSP host sources. Multiple organization checkbox values are accepted only in the consent form; all other OAuth fields remain single-valued.
Authorization responses to validated redirect URIs include the issuer and
original state. Denial returns access_denied.

POST /oauth/token (form encoding) exchanges a one-use, five-minute code
bound to client, redirect, resource, scope and S256 challenge. Opaque access
tokens are valid for up to one hour, with refresh grants valid for 30 days.
Refresh rotates both tokens, invalidating the old access token; replay of
a used refresh token revokes the grant. Scope can be reduced, not elevated,
and current membership rights apply. Token secrets are only stored as
hashes. POST /oauth/revoke revokes the grant. Settings → MCP has separate personal and OAuth tabs; either type can be revoked. Account disable,
membership removal and organization archive also invalidate
pending codes and connections.

Scopes: runbooks:read and runbooks:write (write includes read).
Both authentication paths use the same MCP tools, ACL checks and audit.
The initial implementation is a local authorization server, not an OIDC
provider: no CIMD, ID tokens, confidential client authentication, SSO or MFA
yet. Practical acceptance with real external clients (ChatGPT, LM Studio or
equivalent Bearer client), write/ACL/revocation behavior and the HTTPS reverse
proxy path remains required before final 0.4.0; a synthetic OAuth client test
does not establish actual host interoperability.

References:
- https://developers.openai.com/plugins/build/auth
- https://github.com/modelcontextprotocol/go-sdk
- https://modelcontextprotocol.io/specification/

## Inventory tools (033)

Inventory tools require an explicit organization UUID from list_organizations.
Read-only tools: list_assets (query, kind, allocation, archived, offset),
get_asset, list_asset_history, list_asset_components, list_stock (query, low,
archived, offset), get_stock (view: detail/lots/history). Write tools:
write_asset (create/update/archive/restore), asset_lifecycle
(move/dispose/transfer), write_stock (create/update/receive/consume/return/move/
adjust/extract/dispose/archive/restore). The write tools accept current
versions, request_key and the same fields as the corresponding Inventory REST
operation. Quantity and other stock fields are strings. For lifecycle fields,
use the JSON types in docs/inventory.md. Private detached custody cannot be
accessed or assigned via MCP. Both source and destination must be explicitly
allowed by the credential for cross-organization operations, in addition to
live user rights. History is pre-filtered by credential scope before paging.
All calls use the same validated database services and are audited. No Vault
secret values are exposed.

Migration 034 adds list_asset_links and write_asset_link. They accept explicit
org_id and id plus version, target_id, target_version (for software/device),
kind asset/runbook, action add/remove, and request_key for mutation. Both source
and target scope must allow access; standalone Runbooks require outside scope.
Vault links (even labels) are deliberately excluded from MCP.

## Agent tools (035–048)

Agent tools require an explicit organization UUID and intersect the token
scope with current membership role. Read-only tools: list_agents, get_agent,
list_agent_history, list_agent_requests, list_registration_keys,
list_schedules, list_discovered, list_discrepancies, list_stock_suggestions, list_inventory_suggestions,
get_agent_policy. Write tools: write_schedule, write_group,
create_agent_request, bulk_agent_request, cancel_agent_request,
resolve_discovered_match, resolve_discrepancy, resolve_stock_suggestion, resolve_inventory_suggestion,
write_agent_policy. Requests use the fixed server request kinds and bounded
payloads; cancellation is a request, not an immediate remote command. Matching,
discrepancy and stock-suggestion decisions never cascade Inventory changes;
primary inventory host/component creation is audited as system for automatic
policy actions and as the real user for manual acceptance;
confirmed stock suggestions call the existing Inventory lifecycle extract
transaction with request-key replay and manual confirmation; confirmed
composition reconciliation proposals call the existing Inventory lifecycle,
stock or primary-inventory transactions after current source/target/version
and identifier rechecks.
Registration-key metadata is readable but key creation, rotation and secret
values are not available through MCP. Agent credentials, digests, snapshot
payloads and audit details are never returned. Policy `retention_days` is
retained for API compatibility but does not prune snapshot history (owner
decision 25.12: history is permanent for the agent record). All calls are
audited through the integration audit without secrets.

The tool catalog has 24 read tools and 44 tools with a writable credential
(20 write tools).
