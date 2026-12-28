# Runbooks — 0.4 implementation

## Model and authorization

Collections belong to an organization. Documents belong to collections; the
current Markdown body and title are stored separately from immutable revisions.
An editor must supply the revision being edited. A stale revision yields HTTP
409; restoring an older version means copying it into the editor and saving a
new revision, not changing history. PostgreSQL simple full-text search indexes
title and body (language-neutral token matching, not Russian stemming). Lists
are paginated, 100 records per request.

The restricted runtime has no direct grants on the Runbooks tables. Fixed
search-path SQL functions validate a live session and membership, and authorize
each read/write. Owner/admin/editor can create and edit in active organizations;
viewer can read only. Archived organizations are excluded. This first slice
uses organization/collection-inherited permissions, not per-document overrides.
Writes use idempotency keys and optimistic revisions; audit records record actor
and object ID, not content. Body limit 1 MiB UTF-8. Raw HTML is skipped by the
React Markdown renderer; external images are disabled. HTTP(S) links open only
when explicitly clicked. No document text is executed.

## API (session + same-origin CSRF on mutations)

GET /api/v1/runbooks/collections?org=&offset=
GET /api/v1/runbooks/documents?id=&org=&q=&offset=
GET /api/v1/runbooks/document?id=
GET /api/v1/runbooks/history?id=&offset=
GET /api/v1/runbooks/revision?id=&offset=REVISION
POST /api/v1/runbooks/write

Write actions:
- collection.create: org_id, title, request_key.
- document.create: collection_id, title, body, request_key.
- document.update: id, title, body, revision, request_key.
- collection.assign: collection_id, org_id, title, request_key.

IDs are UUIDs. The write endpoint returns id, collection_id, and revision when
applicable. GET /api/v1/runbooks/purge-impact?id= returns counts and a snapshot
for an archived organization owner. POST /api/v1/organizations/{id}/purge
requires the matching snapshot when collections are present. Writes and
ownership changes share the organization lifecycle lock.

## Organization lifecycle

Detach preserves collection/document UUIDs, content and revisions. The
requesting owner becomes the sole custodian; other former members cannot access
the retained collection. Retained collections are read-only until assigned to
an active organization where the custodian has owner/admin rights. Assignment
moves the collection and its documents as a unit without inheriting former ACLs.
Delete explicitly removes local revisions, documents and collections before
removing the organization. Unknown module foreign keys still block purge.
No external objects or users are deleted. Document attachments follow their document lifecycle. Inventory asset cards can link to Runbook documents across the same organization or an authorized standalone collection (migration 034); links are metadata-only, require live ACL on both sides, are hidden when the target is out of scope, and are removed only when either object is permanently deleted. The Runbook UI does not yet display the reverse list of linked assets on a document.

## Current UI and next work

Responsive collection/document/editor panels, search, source/split/preview,
Markdown toolbar, starter runbook templates, revision viewer, restore-as-new
revision, single-file Markdown export, RU/EN and themes. Visual editor, document
attachments with confirmed single and bulk deletion, on-demand Mermaid diagrams,
collection/document archive, restoration
and moves, four built-in starter templates, reusable document templates,
per-document ACL, collection scopes, MCP tools (including Inventory links) and
portable ZIP bundle export/import are included. User-managed template libraries
outside reusable document marking, collection bulk export, password-change UI/MFA
and the Runbook-side reverse list for Inventory links remain pending.

## Visual editing and diagrams

Milkdown Crepe 7.25.0 (MIT), with its source preservation option, provides a
visual editor while Markdown remains canonical. The source/split modes remain
available for unsupported Markdown extensions. AI and LaTeX features are
disabled. One permanent localized M.I.R.V. toolbar replaces the native and
selection popup toolbars. Formatting actions are keyboard accessible; active
marks use the application theme. Insert normal HTTP(S) links from the link
dialog, and Vault references at the cursor through the ACL-filtered picker
(only when an organization and a configured Vault are available). A reference
contains identifiers, never revealed values. File and image insertion uses
the saved document attachment picker and the authorized attachment URL; it
keeps visual mode and inserts at the cursor, never a remote or temporary URL.
The visual editor and Mermaid 12.4.1 (MIT) load on demand. Mermaid fenced
blocks render only on request, strict security, no HTML labels, bounded input,
no configuration directives or click actions. The resulting SVG is displayed
as an image, not injected as document HTML. CSP allows inline CSS for the
editor/diagram layout and blob images, not inline scripts or external origins.

## Attachments

Attachments are bounded blobs stored in PostgreSQL. This deliberately differs
from the original separate filesystem-storage proposal: transactionality,
tenant lifecycle and a single consistent database backup take precedence for
small files. The existing attachment volume remains reserved for future
storage backends. Limits: 10 MiB/file, 50 MiB and 100 files/document. No
antivirus scan yet; arbitrary files are downloaded as octet-stream with
attachment disposition, never executed by the app. Only sniffed
PNG/JPEG/GIF/WebP can be served inline; SVG and HTML are always downloads.
Direct access is authenticated and follows the document's ACL. Uploads and
deletions require same-origin CSRF; writes require a request key. Attachments
survive document revisions and detached collections; permanent organization
deletion removes owned attachment rows via the document FK. Unknown module
dependencies still block purge. Historical Markdown can refer to the same
attachment UUID. Deleting an attachment physically removes its row; links in
current and historical revisions are not checked or rewritten, so broken
links are accepted by owner decision. The single Markdown export is not an
offline attachment bundle; the portable ZIP bundle below includes the
document's own current attachments, while revision history, ACLs and
collection bulk export are not included.

GET /api/v1/runbooks/attachments?id=DOCUMENT_UUID — list metadata.
POST /api/v1/runbooks/attachments?id=DOCUMENT_UUID&name=FILENAME — binary body,
Content-Type application/octet-stream, X-MIRV-Request-Key, X-MIRV-CSRF.
GET /api/v1/runbooks/attachment/UUID — download; inline=1 enables safe raster
image display. No public links, no external image loading.
POST /api/v1/runbooks/attachments/delete — JSON body `document_id`, `ids`
(1–100 attachment UUIDs) and `request_key`; same-origin CSRF. Requires write
access to the active document and collection; verifies every attachment belongs
to that document before deleting anything, records per-attachment audit events
and replays the same request key idempotently. It never modifies document text
or revision history and cannot delete attachments of another document.
In the editor, writers can delete one attachment or select several/all of the
current document's attachments with checkboxes. Every deletion opens a
confirmation dialog with the file count; cancel changes nothing. After success
the list updates in place without a reload and the unsaved editor draft is
preserved. Links in the current document and historical revisions are neither
checked nor rewritten, so broken links are accepted.

## Collection and document lifecycle

The active directory and archive are separate views. Archived collections
remain readable, including their documents, revision history and attachments.
Archiving a collection does not modify its children's independent archive
flags. Restoring it does not restore documents that were archived separately.
Document content edits, creation in an archived collection, and attachment
uploads are rejected by the server, not just disabled in the UI.

Collection rename/archive/restore/move requires owner or admin membership.
Document archive/restore and within-organization moves allow editors too.
Cross-organization moves require owner/admin on BOTH organizations; the
dialog explicitly confirms the change of access. UUIDs, Markdown, revisions
and attachments follow the document or collection; former organization
membership no longer provides access. Links to other documents and external
objects are not copied. Both sides of a cross-organization move are audited.
Unassigned collections can be assigned by their custodian as before.

POST /api/v1/runbooks/manage accepts action, id, version, request_key, plus
name for collection.rename or destination UUID for collection.move
(organization) / document.move (collection). The version is the collection's
lifecycle_version or the document's current revision. Supported actions:
collection.rename, collection.archive, collection.restore, collection.move,
document.archive, document.restore, document.move. Replays use the same
request key; stale versions and invalid lifecycle states return 409.
Document lifecycle actions append an unchanged content snapshot to revision
history so a stale editor cannot silently overwrite a moved/restored document.
GET /api/v1/runbooks/archived-collections and archived-documents use the same
filters and pagination as their active equivalents. Direct document reads
return both archived_at and collection_archived_at.

Permanent deletion of individual documents/collections is not implemented
yet; archiving is reversible. Organization purge still includes archived
collections, documents, revisions and attachments.

## Starter templates

Four localized built-in templates can be inserted as editable Markdown:
operational runbook, incident analysis, service record, and backup recovery.
They contain sections, not fictitious client data. Reusable templates marked
from existing documents and per-document ACL are implemented below; bundle
export/import is described in the portable document bundle section. A separate
user-managed template library and collection bulk export remain pending.

## Local accounts and finer access control

Instance administrators create local accounts, set display names and disable or
enable accounts. No password hashes or sessions are returned by the directory.
Account creation has an idempotency key (replaying the same username/display
name returns the original account and does not change its initial password).
Disabling revokes all current sessions; re-enabling requires a new sign-in.
Instance administrators cannot disable their own or other instance-admin
accounts. Disabling a sole active owner or an unassigned collection custodian
is blocked. Account deletion, password change/reset, invitation flow, additional
instance-admin provisioning and MFA are still pending.

Organization owners manage owner/admin/editor/viewer membership; organization
admins manage editor/viewer membership only. Use an existing username to add a
member. No self-removal or self-role changes. Role updates check the expected
prior role; repeated desired state is a no-op. Removing membership immediately
removes its explicit Runbooks grants; re-adding does not restore them.

Collections and individual documents can be restricted to selected organization
members. Owner/admin retain access; editor/viewer are capped at their membership
role. Document policy intersects the collection policy, never overrides it.
All document reads, history, FTS, attachment download/upload/deletion and mutations
enforce the effective role. ACL changes use an independent version for stale
write protection and are audited. No direct runtime grants to ACL data.

Moves that involve restricted records require administrators of both source and
destination (or the same organization's admin). Moving a document out of a
restricted collection preserves the inherited restriction on the document.
Cross-organization moves retain restriction flags but clear personal grants;
owners/admins of the destination must explicitly grant access again. Detach
and later assignment similarly clear prior grants. Disabled users cannot
access records even if a grant is retained; re-enabling restores their
existing memberships and grants. Unknown dependent modules still block purge.

API:
- GET /api/v1/accounts?q=&offset=; POST /api/v1/accounts
  (username, display_name, password, request_key).
- POST /api/v1/accounts/{id}/change (action rename/disable/enable, display_name
  for rename).
- GET /api/v1/organizations/{id}/members?offset=; POST same route
  (username, role, expected; none means no membership).
- GET /api/v1/runbooks/acl?kind=collection|document&id=;
  POST /api/v1/runbooks/acl (kind, id, restricted, users UUID array, version).
  All mutations require session and CSRF. Empty restricted allowlist means
  owners/admins only. Maximum 1,000 explicit grants per resource.

## Reusable documents as templates

An active document can be marked or unmarked as a reusable template by its
organization owner/admin. Editors can create a new document from an eligible
template in the same collection. The original document, UUID, and history
remain unchanged by instantiation. The new document starts at revision 1.
The template mark/unmark operation is itself version-checked and audited.

Template eligibility requires a non-archived collection and document, an
assigned organization, no separate restrictive document ACL, no attachments,
and no internal attachment URL in the Markdown. Collection-level restrictions
still apply to both the source and new document. A marked document that later
becomes ineligible is omitted from the template picker and cannot be cloned
until eligible again. The flag can still be removed. References to external
resources remain references; they do not grant access to those resources.
No attachment payload or prior revisions are copied.

GET /api/v1/runbooks/templates?id=COLLECTION_UUID&offset= lists eligible
templates (100 per page). POST /api/v1/runbooks/template accepts action
mark/unmark/instantiate, id, version, request_key, and title for instantiate.
The API never accepts a destination collection: cloning is confined to the
source collection. All operations require a session, CSRF on writes, and
current authorization. The new document is editable like any other document.

## Password rotation groundwork (not exposed in 0.4)

The implemented but unregistered local identity handlers are intended for POST /api/v1/auth/password for self-service
rotation and POST /api/v1/accounts/{id}/password for instance-admin reset
of an ordinary account. Both require the caller's current password for
reauthentication, a new password of at least 12 bytes, a valid session, and
same-origin CSRF. Other instance administrators cannot be reset through this
API. Sessions of the affected account are revoked. Login checks the verified
credential again under the lifecycle lock before issuing a new session, so
a concurrent password change invalidates a stale login attempt. A successful
self-change clears the current browser cookie. Password values must never be
written to logs, command histories or audit events. MFA, recovery and the
password-change UI remain pending. The two routes are deliberately not registered in 0.4: dedicated integration tests have not been completed. Do not call them until a later verified release exposes them.

## Portable document bundle (version 1)

GET /api/v1/runbooks/bundle?id=DOCUMENT_UUID returns a ZIP containing
manifest.json (format mirv-runbook-1, title, attachment IDs and original
filenames), document.md (current saved Markdown), and attachments/UUID
entries for the document's own immutable files. The attachment identifiers
in document-local URLs are rewritten to relative paths. A bundle contains
only the current saved revision, not history, ACLs, credentials, or data
from linked documents. Cross-document references are not resolved. Export
is available to users with read access to that document.

POST /api/v1/runbooks/bundle?collection=COLLECTION_UUID takes an application/zip
body, X-MIRV-Request-Key, and the same-origin CSRF header. Import requires
owner/admin access to the selected active collection. It creates a new,
restricted document (owners/admins only), revision 1, and fresh attachment
IDs, remapping internal relative links. Review the imported content and
explicitly assign access afterwards. Existing records are never overwritten.
The archive is processed in memory, never extracted onto the filesystem.
Unexpected paths, duplicate entries and non-regular files are rejected.
Limits: 54 MiB compressed archive, 1 MiB Markdown, 10 MiB/file,
50 MiB total attachments, 100 files. One bundle operation per app process
may run at a time. Import is transactional and request-key protected.
This portable format is not a substitute for a full database backup;
collection/bulk export and historical-revision transfer are future work.

## Workspace navigation (0.2.1)

Open Runbooks to browse collections or search across the knowledge base. The local organization filter initially includes all accessible organizations. Catalog controls and search use the available workspace width. Choose a collection to browse its documents; use active/archive tabs and sorting for the current page. Existing documents open in a dedicated reader. Select Edit to enter the full-width editor, Save to return to the reader, or Cancel to discard changes after confirmation. The application navigation stays visible; the reader and preview share Markdown typography and padding. Collection and document administrative actions are in contextual menus. Templates, attachments, revision history and import/export retain their existing ACL and API semantics.


## MCP Runbooks tools

MCP exposes the existing Runbooks read/write service layer for active and
archived collections/documents, collection and document rename/move,
archive/restore, attachments (metadata list, base64 read/add within transport
limits, permanent delete of a document's attachment), templates and revision
history, while preserving organization, shared and restricted collection
scopes, live ACL and outside-scope checks. Writes reuse request keys,
optimistic versions/revisions, audit and the lifecycle lock; detached
collections stay private and read-only. Attachment deletion never checks or
rewrites links in current or historical Markdown. See `docs/mcp.md` for the
tool catalog and transport limits.

## Collection scopes (0.3.0-rc.2)

The local organization filter supports all collections, a particular organization or outside organizations. A new collection may belong to an organization, be shared with active M.I.R.V. accounts, or be restricted to explicitly granted accounts. Detached legacy data is distinct and never implicitly shared. Changing scope requires current management permission, the current lifecycle version and explicit confirmation; incompatible ACL grants are removed rather than silently transferred. References to Vault in current or historical Markdown block cross-scope moves. The reader and editor preview use the same content width and Markdown rendering; the visual editor has an explicit toolbar and Vault reference insertion where available.
