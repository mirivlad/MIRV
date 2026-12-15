# MCP integration — first slice, unreleased

The official Go MCP SDK v1.9.1 provides a stateless Streamable HTTP endpoint
at the exact configured public origin plus /mcp. JSON responses and the
SDK's protocol negotiation support MCP clients without persistent server-side
sessions. The transport requires an integration credential on every request.
Origin, if present, must equal MIRV_PUBLIC_ORIGIN. No browser cookie or
general REST API authentication is accepted by the MCP adapter.

## Personal credentials

Settings → MCP allows a user to create a personal token for exactly one
active organization, with read or read/write access and a lifetime of
1–90 days (default 30). The token is shown only once. Only its SHA-256 digest
is stored; the list endpoint returns metadata, never the secret. Tokens
can be revoked individually. Membership removal, account disable, password
rotation and organization archive revoke the corresponding credentials.
Reactivation of an account or organization does not restore them.

Personal token authentication uses Authorization: Bearer <personal token>.
The token itself cannot elevate permissions or serve as a browser session.
Live membership role and the effective collection/document ACL are checked
again for every operation. A viewer cannot get a write token; role
downgrades affect existing credentials immediately. Cross-organization
access is denied even for an instance administrator.

Available tools:
- list_collections, search_documents, get_document, list_revisions,
  get_revision (read).
- create_collection, create_document, update_document (read/write only).
Writes require an idempotency key and updates require the current revision.
No deletion, account management, organization management, attachment upload
or ACL changes through MCP in this slice. Every successful tool call records
the integration credential ID, user, organization and action, without
document text or credential material.

The database adapter creates a synthetic session only inside the same
transaction to reuse the existing Runbooks ACL checks; it is never returned
to a caller or committed to the session table. The lifecycle lock serializes
calls with membership, archive, credential revocation and document moves.
Existing direct runtime-table restrictions remain in force.


## OAuth authorization code flow (unreleased)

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
scope and a list of eligible organizations. The user must explicitly select
an organization and allow access. If no browser session is available, sign
in in another tab and continue on the consent page; the existing Strict
SameSite browser cookie policy is retained. POST consent is origin-checked
and bound cryptographically to the browser session and exact request.
Authorization responses to validated redirect URIs include the issuer and
original state. Denial returns access_denied.

POST /oauth/token (form encoding) exchanges a one-use, five-minute code
bound to client, redirect, resource, scope and S256 challenge. Opaque access
tokens are valid for up to one hour, with refresh grants valid for 30 days.
Refresh rotates both tokens, invalidating the old access token; replay of
a used refresh token revokes the grant. Scope can be reduced, not elevated,
and current membership rights apply. Token secrets are only stored as
hashes. POST /oauth/revoke revokes the grant. Settings → MCP lists both
personal and OAuth connections and can revoke either. Account disable,
password change, membership removal and organization archive also invalidate
pending codes and connections.

Scopes: runbooks:read and runbooks:write (write includes read).
Both authentication paths use the same MCP tools, ACL checks and audit.
The initial implementation is a local authorization server, not an OIDC
provider: no CIMD, ID tokens, confidential client authentication, SSO or MFA
yet. Test against real ChatGPT and LM Studio after deployment; a synthetic
OAuth client test does not establish actual host interoperability.

References:
- https://developers.openai.com/plugins/build/auth
- https://github.com/modelcontextprotocol/go-sdk
- https://modelcontextprotocol.io/specification/
