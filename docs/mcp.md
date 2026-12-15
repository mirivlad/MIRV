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

## OAuth — required for 0.2, not implemented in this slice

The OAuth authorization server must issue the same scoped integration
credentials using authorization code + PKCE S256, dynamic client
registration, resource and issuer binding, explicit consent to organization
and read/write scope, short-lived access credentials and revocable refresh
credentials. Publish protected resource and authorization server metadata;
advertise the exact metadata URI in the 401 challenge only when the OAuth
flow is implemented. Require exact redirect URI matching, no wildcard
redirects, and bind authorization codes to their client, redirect, resource
and PKCE verifier. Return the issuer on authorization responses (RFC 9207).
No token passthrough. Use the same ACL adapter for both credential types.
Test discovery, DCR, consent, code exchange, refresh, scope reduction,
revocation and cross-organization denial before marking OAuth complete.

References:
- https://developers.openai.com/plugins/build/auth
- https://github.com/modelcontextprotocol/go-sdk
- https://modelcontextprotocol.io/specification/

Do not publish 0.2 until both authentication paths pass integration tests.
