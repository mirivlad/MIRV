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

Available base read tools: list_collections, search_documents, get_document, list_revisions, get_revision, list_attachments, get_attachment, list_templates, list_organizations, list_directory. Inventory read tools are listed below.

Additional base write tools: create_collection, rename_collection, archive_collection, restore_collection, move_collection, create_document, update_document, archive_document, restore_document, move_document, write_template, add_attachment, delete_attachment, create_organization, rename_organization, create_directory_record, update_directory_record. Creation of organizations requires an instance administrator and all/exclude scope; rename requires current management permission and expected_name. Directory updates require current version, and writes require an idempotency request_key. No permanent document/collection deletion, account management, ACL change or Vault values through MCP. Successful calls are audited without document text or credential material.

The database adapter creates a synthetic session only inside the same
transaction to reuse the existing Runbooks ACL checks; it is never returned
to a caller or committed to the session table. The lifecycle lock serializes
calls with membership, archive, credential revocation and document moves.
Existing direct runtime-table restrictions remain in force.

## Runbooks tools (005–053)

The MCP adapter exposes the existing Runbooks service layer; it does not
implement a second storage or authorization path. Every call intersects the
credential's organization/outside scope with the live account, membership role,
collection/document ACL, organization archive state and collection/document
archive state. Read-only credentials receive only read tools; token scope and
role checks still happen server-side on every call. A missing write tool in an
external client usually means the token is read-only or lacks the organization
or standalone (outside) scope, not that the server has no implementation.
Detached legacy collections remain private and read-only and are excluded.

Read tools:
- `list_collections` (`org_id`, `archived`, `outside`, `offset`) lists active
  or archived accessible collections in organizations and standalone shared or
  restricted domains; page size 100. `outside=true` selects only standalone
  collections and cannot be combined with `org_id`.
- `search_documents` (`org_id`, `q`, `collection_id`, `archived`, `outside`,
  `offset`) searches accessible active or archived documents, including
  documents in archived collections; page size 100. Results contain IDs,
  collection IDs, revisions, template/restriction flags, archive timestamps,
  scope type and organization.
- `get_document` (`id`) returns Markdown source, current revision, template
  flag, restriction flags, archive state, collection archive state, role,
  organization and scope type. `update_document` is also the document rename
  operation (title + Markdown with current revision), matching REST; there is
  no separate parallel rename action.
- `list_revisions` (`id`, `offset`) and `get_revision` (`id`, `offset` = exact
  revision number) return immutable history, including unchanged snapshots
  appended by archive, restore, move and template mark/unmark.
- `list_attachments` (`document_id`) returns attachment metadata (ID,
  filename, MIME type, byte size, creation time) for an accessible document.
- `get_attachment` (`id`) returns `filename`, `mime`, `size`, `id` and
  `content_base64` (standard base64 for the immutable bytes). It follows the
  document ACL and archived readability, and never serves HTML or SVG inline.
- `list_templates` (`collection_id`, `offset`) lists eligible reusable
  templates visible to the caller in that collection; page size 100.

Write tools:
- `create_collection` (`org_id` and/or `scope_type=organization|shared|restricted`,
  `title`, `request_key`) creates an organization collection or an explicit
  standalone `shared`/`restricted` collection. Standalone creation requires an
  instance administrator and a token with `outside=true`. `create_document`
  creates a Markdown document in an accessible active collection.
- `update_document` (`id`, `title`, `body`, `revision`, `request_key`) writes a
  new revision without overwriting history; stale revisions fail with
  `revision conflict`. Archived collections and documents reject edits and
  creation with `lifecycle conflict`.
- `rename_collection` (`id`, `name`, `version`, `request_key`) requires the
  current collection `lifecycle_version` and owner/admin membership.
  `archive_collection` and `restore_collection` (`id`, `version`,
  `request_key`) change only the collection's archive flag; they do not
  archive or restore child documents. Archived collections remain readable
  with documents, history and attachments.
- `move_collection` (`id`, `destination`, `version`, `confirmed=true`,
  `request_key`) moves a collection to another organization UUID or switches
  standalone scope with `shared`/`restricted`. The token must allow write
  access to both applicable domains; owner/admin rights are required on the
  applicable organizations, and leaving an organization also requires an
  instance administrator. Moves clear incompatible personal grants as in REST,
  reject incompatible historical Vault references and append/audit both sides.
- `archive_document` and `restore_document` (`id`, `version=current revision`,
  `request_key`) require an active parent collection, append an unchanged
  revision snapshot and increment the document revision. `move_document`
  (`id`, `destination` collection UUID, `version`, `confirmed=true`,
  `request_key`) moves between collections, requires editor rights within an
  organization and owner/admin rights for cross-organization or restricted
  moves, plus token scope on both organizations. Document UUIDs, Markdown,
  revisions and attachments follow the document; both sides are audited.
- `write_template` (`id`, `action=mark|unmark|instantiate`, optional `title`
  for instantiate, `version`, `request_key`) marks/unmarks reusable templates
  (owner/admin) or instantiates one as a new revision-1 document in the same
  collection (editor). Eligibility reuses the existing rules: active assigned
  collection/document, no restrictive document ACL, no attachments and no
  internal attachment URLs; instantiating a private/attachment document fails
  with `template unavailable or incompatible`. The source document and history
  are unchanged.
- `add_attachment` (`document_id`, `filename`, optional `mime`,
  `content_base64`, `request_key`) uploads bytes through the existing
  attachment service and idempotency/quotas (10 MiB/file, 50 MiB and 100
  files/document). Allowed MIME values are `application/octet-stream`
  (default), `image/png`, `image/jpeg`, `image/gif` and `image/webp`; serving
  still re-sniffs bytes. MCP JSON/HTTP transport caps a request at 7 MiB
  (about 5 MiB raw attachment), so larger files use the REST attachment upload.
- `delete_attachment` (`document_id`, `id`, `request_key`) permanently deletes
  one attachment through the shared server deletion service. Current and
  historical Markdown links are never checked or rewritten; broken links are
  allowed by explicit owner decision. Requires live write permission on the
  active document/collection (archived or detached objects fail), verifies the
  attachment belongs to that document and records per-attachment audit events
  without filename or content. Request-key replay returns the original result.
  The shared REST endpoint `POST /api/v1/runbooks/attachments/delete` accepts
  one or multiple attachment IDs (`ids`, 1–100) for a single document; MCP
  exposes single deletion.

All Runbooks writes reuse the existing request-key fingerprints, optimistic
versions/revisions, live ACL checks, audit events, outside audit events and
transactional lifecycle lock. MCP integration audit records the action without
document text, attachment bytes or credential material. Version, lifecycle,
template, Vault-reference, quota and request-key conflicts return explicit
MCP errors (`revision conflict`, `lifecycle conflict`, `template unavailable or
incompatible`, `incompatible Vault reference in document history`, `attachment
quota exceeded`, or a request-key/revision conflict); unavailable or
out-of-scope objects return `record unavailable or access denied`.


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
proxy path remains required before relying on MCP as a production interface;
a synthetic OAuth client test does not establish actual host interoperability.

References:
- https://developers.openai.com/plugins/build/auth
- https://github.com/modelcontextprotocol/go-sdk
- https://modelcontextprotocol.io/specification/

## Inventory tools (033–052)

Inventory tools require an explicit organization UUID from `list_organizations`.
The credential must have read/write scope for mutation tools; read-only
credentials receive only the read catalog. A missing write tool in an external
client is usually a read-only token or missing organization scope, not an
absent server implementation. Token organization scope and current live
membership/role are checked server-side on every call. Private detached custody
(`unassigned`) cannot be accessed or assigned via MCP.

Read-only tools: `list_assets` (query, kind, allocation, archived, stock for
warehouse/reserve, offset), `get_asset` (card configuration, composition and
software fields, directory labels and conflict flags), `list_asset_history`
(change history with snapshot payloads, lifecycle events and actor_type),
`list_asset_components` (installed host components, including archived, page
size 100), `list_asset_targets` (query, offset; same-organization physical host
candidates for component install/move), `list_expiring_software` (offset;
results ordered by expiry date then asset ID, page size 100), `list_stock`
(query, low, archived, offset; page size 100), `get_stock` (view:
detail/lots/history; lots and history page size 100), `list_asset_links` (kind,
query, offset) and `list_asset_link_targets` (kind asset/runbook, query, offset;
Vault excluded).

Write tools: `write_asset` (create/update/archive/restore),
`asset_lifecycle` (move/dispose/transfer), `write_stock` (create/update/receive/
consume/return/move/adjust/extract/dispose/archive/restore) and
`write_asset_link` (add/remove software/device or Runbook links). Write tools
accept current versions, request_key and the same fields as the corresponding
Inventory REST operation. Quantity and other stock fields are strings.
`write_asset` update is a complete replacement of editable fields, including
manufacturer, component_type and software fields; omitted optional values reset
to defaults/empty and null clears nullable dates/references. Current cards
expose `serial_conflict` and `inventory_conflict`; resolve an identifier
conflict by updating the card with a unique or empty identifier (the service
rechecks the whole identity group, rejects duplicates and clears flags
atomically). Duplicate serial and inventory-number errors are returned
explicitly. For lifecycle fields, use the JSON types in `docs/inventory.md`.

### Stock and component operations

`list_stock` and `get_stock` return exact decimal quantities as strings, the
item's minimum threshold and computed `low` flag. `get_stock` `lots` exposes
receipt provenance (`received_on`, `supplier`, `location_id`/`location_name`,
current and initial quantity); transferred quantities preserve the original
receipt date, supplier and lot identity. `get_stock` `history` exposes immutable
operation events with `allocations` (`lot_id`, quantity, receipt date and
location), `asset_id` for extraction and `destination_item_id` for stock
moves. Component cards
created from stock retain the lot's supplier, purchase date and location and
record the source `stock_item_id`, `stock_lot_id` and `stock_item_name` in their
`create` history event, so origin and later component lifecycle remain visible
through `list_asset_history` and `get_asset`.

- `write_stock`: `create`/`update` (`name`, `unit`, optional `minimum`, `notes`;
  unit is immutable), `receive` (`quantity`, `date`, optional `supplier`,
  `location_id`, `notes`), `consume` (`quantity`, `date`, optional `lot_id` and
  `notes`; oldest lot first without `lot_id`), `return` (`quantity`, `date`,
  `return_event_id` from a consume history event, optional `location_id`,
  `notes`; cumulative returns cannot exceed the consumption), `move` (`quantity`,
  `date`, optional `lot_id`, `location_id`; same-organization or explicit
  `target_org_id` cross-organization move, optional `target_item_id` +
  `target_version` for an existing destination), `adjust` (`lot_id`, observed
  `quantity`, `date`, required reason in `notes`), `extract` (one piece:
  `quantity` "1", `date`, optional `serial_number`, `manufacturer`,
  `component_type`, `notes`, and `host_id` + `host_version` to install directly
  into an active host in the same organization), `dispose` (`quantity`, `date`,
  optional `lot_id`, `disposition` sold/transferred/recycled/lost, `recipient`
  required for sold/transferred, `notes`), `archive` (zero balance only) and
  `restore`. `assign` and unassigned custody are excluded over MCP.
- `write_stock` cross-organization `move` requires write access and token scope
  for both organizations. A destination with the same normalized name and unit
  is reused only when unique; otherwise it is created atomically without copying
  the source minimum/notes. Multiple matches fail with `ambiguous stock
  destination` and require explicit `target_item_id` + `target_version`.
- `asset_lifecycle` `move` installs, moves or uninstalls a component (`target_id`
  + `target_version` for a same-organization active host, or `allocation`
  warehouse/reserve/repair to detach; an attached component requires
  `source_version` from its current host). `dispose` records `disposition`,
  `date`, `recipient`, optional `sanitization`, `notes`; `price` and three-letter
  `currency` are allowed only for `sold`. Disposing assembled equipment requires
  `children` with every installed component's `id`, numeric `version` and
  `decision` (`include`, `warehouse`, `reserve`, `repair`); the sale total is
  recorded once on the parent and included children link to it through
  `included_in_id` without duplicating the amount. Disposition does not archive
  the card or create accounting documents.
- `asset_lifecycle` `transfer` moves an asset or a whole assembly to explicitly
  allowed `target_org_id`; `children` lists all installed component `id`/numeric
  `version` values and `source_version` is required when detaching an attached
  component. Both source and destination token scope and live write roles are
  required. An independently transferred component is detached to destination
  warehouse stock; directory references are cleared and outgoing/incoming
  history stays scoped separately.

Stock checks and conflicts are never bypassed: overdrawing, over-returning,
moving insufficient quantity, archiving non-zero stock, stale versions or
request keys, ambiguous destinations, invalid hosts, incomplete or changed
assembly children, and duplicate identifiers fail atomically without keeping
partial balance, lot, version or history changes. MCP returns explicit reasons
for these cases (`insufficient stock quantity`, `ambiguous stock destination`,
`revision conflict`, `lifecycle conflict`, `invalid parent or composition
target`, `assembly changed or incomplete`, `duplicate serial number`, `duplicate
inventory number`, `request-key conflict` or `access denied`).

Both source and destination must be explicitly allowed by the credential for
cross-organization operations, in addition to live user rights. Link candidate
search and link mutations require a live editor/admin/owner role in the source
organization. History is pre-filtered by credential scope before paging. All
calls use the same validated database services and are audited. `expiring_software`
is a shared service: the REST endpoint uses its compatible one-argument wrapper
and the MCP tool supplies the explicit organization UUID and offset. No Vault
secret values or Vault links are exposed. Agent tools cover discovered-device
conflicts, discrepancies and composition/stock suggestions through the same
Inventory services.

Known incomplete parity limitations (deliberately not implemented over MCP
without separate approval):

- **CSV/XLSX import and export** remain REST-only. They carry binary/base64
  spreadsheet files with a validated preview/rollback transaction, formula and
  size checks; keeping them on the REST exchange endpoints avoids duplicating
  that transport and spreadsheet parser in the MCP adapter.
- **Private detached custody** (`unassigned` listing and the `assign` action)
  is excluded. MCP credentials are scoped to explicit authorized organizations
  and current membership; an unassigned card has no organization and belongs
  only to its personal custodian, so exposing or assigning it would require a
  separate non-organization credential model.
- **Vault links** (`kind=vault` in links, link targets and link writes) are
  excluded entirely, including labels. MCP must not expose Vault metadata or
  secret values; Vault relationships remain available only through the UI/REST
  contract described in `docs/inventory.md`.

## Agent tools (035–051)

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

The tool catalog has 31 read tools and 62 tools with a writable credential
(31 write tools).
