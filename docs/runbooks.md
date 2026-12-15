# Runbooks — first vertical slice (unreleased)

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
No external objects or users are deleted. Document attachments follow their document lifecycle. Cross-module links are not yet implemented; integrate their cleanup and impact counts before those modules ship.

## Current UI and next work

Responsive collection/document/editor panels, search, source/split/preview,
Markdown toolbar, starter runbook template, revision viewer, restore-as-new
revision, single-file Markdown export, RU/EN and themes. Visual editor, document attachments and on-demand Mermaid diagrams are now included. Collection/document archive and individual move remain pending. MCP, bulk export/import, per-document ACL, richer templates and cross-module
links remain unfinished. Do not publish this partial implementation as 0.2.

## Visual editing and diagrams

Milkdown Crepe 7.25.0 (MIT), with its source preservation option, provides a
visual editor while Markdown remains canonical. The source/split modes remain
available for unsupported Markdown extensions. AI and LaTeX features are
disabled. File insertion is through the document attachment picker, not
arbitrary external URLs or temporary object URLs in the persisted Markdown.
The visual editor and Mermaid 12.4.1 (MIT) load on demand. Mermaid fenced
blocks render only on request, strict security, no HTML labels, bounded input,
no configuration directives or click actions. The resulting SVG is displayed
as an image, not injected as document HTML. CSP allows inline CSS for the
editor/diagram layout and blob images, not inline scripts or external origins.

## Attachments

For the initial 0.2 implementation attachments are bounded immutable blobs
stored in PostgreSQL. This deliberately differs from the original separate
filesystem-storage proposal: transactionality, tenant lifecycle and a single
consistent database backup take precedence for small files. The existing
attachment volume remains reserved for future storage backends. Limits:
10 MiB/file, 50 MiB and 100 files/document. No antivirus scan yet; arbitrary
files are downloaded as octet-stream with attachment disposition, never
executed by the app. Only sniffed PNG/JPEG/GIF/WebP can be served inline;
SVG and HTML are always downloads. Direct access is authenticated and follows
the document's ACL. Uploads require same-origin CSRF and a request key.
Attachments survive document revisions and detached collections; permanent
organization deletion removes owned attachment rows via the document FK.
Unknown module dependencies still block purge. Historical Markdown can refer
to the same immutable attachment UUID. Individual removal is not yet provided
because it must not break revision references. The single Markdown export is
not an offline attachment bundle; full export/import remains pending.

GET /api/v1/runbooks/attachments?id=DOCUMENT_UUID — list metadata.
POST /api/v1/runbooks/attachments?id=DOCUMENT_UUID&name=FILENAME — binary body,
Content-Type application/octet-stream, X-MIRV-Request-Key, X-MIRV-CSRF.
GET /api/v1/runbooks/attachment/UUID — download; inline=1 enables safe raster
image display. No public links, no external image loading.
