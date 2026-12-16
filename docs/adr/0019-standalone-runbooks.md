# ADR 0019 — Standalone Runbooks collections

Status: implementation in progress; security and release acceptance pending.
Scope: TMS 163, with credential scope in 165. This document fixes the policy
before changing the database authorization paths.

## Collection identity and access

A collection outside an organization is not an organization with an invented
UUID. Keep the existing nullable organization foreign key and explicit
custodian. Record whether an outside collection was deliberately created or
classified as shared/restricted. Derive and return one of four scope types:

| Scope | Read | Write / lifecycle |
| --- | --- | --- |
| Organization | Existing organization membership and collection/document ACL | Existing owner/admin/editor rules |
| Shared (outside organizations) | Enabled, authenticated M.I.R.V. accounts, subject to document ACL | Custodian and explicitly authorized collection editors |
| Restricted (outside organizations) | Custodian and explicitly allowed enabled M.I.R.V. accounts, subject to document ACL | Custodian and explicitly authorized collection editors |
| Detached (legacy) | Existing custodian only | Preserve current read-only behavior until explicit classification or assignment |

Organization employees/reference cards are NOT M.I.R.V. accounts. Shared
does not mean anonymous web access, public URL access or automatic external
client access. Instance administrators can create standalone collections.
Creating a standalone collection grants its creator custody. Global account
eligibility does not give write or management privileges. Explicit editor
grants are separate from visibility; for restricted collections every editor
must also be in the read allowlist. Only the custodian manages standalone
ACLs and collection lifecycle. Disabled accounts fail closed. No instance
admin override of another person's restricted collection merely by virtue of
the global admin flag. Organization membership is not required for standalone
grants, nor does it automatically convey them. Restricted documents can
narrow collection visibility but cannot enlarge it. A document import remains
restricted to its manager until explicitly granted.

Store standalone mode only for deliberately classified outside collections;
null mode with a null org_id denotes detached custody. The migration must
leave existing rows unclassified and preserve identifiers, custodian,
revisions, attachments and ACLs. Existing detach operations must produce
custodian-only detached scope, not shared scope. Reassignment to an
organization clears standalone permissions. Do not edit historical migrations.

## Authorized service and audit

Use the existing collection_role/document_role security-definer checks as
the single source for reads, including search, relation lookups, revision
history, attachment download and ZIP export. Mutation paths additionally
check whether the scope is writable rather than inferring writability from
a non-null organization. Test each server-side predicate, not just UI
controls. Keep the same request-key, version, lifecycle lock, archive and
idempotency contracts.

Keep organizational audit events unchanged. Use a separate append-only,
private standalone Runbooks audit relation for operations without an
organization. This avoids introducing a fake organization or weakening the
foundation's NOT NULL audit and RLS policies. Log actor, action, object ID,
time and minimal visibility transition information, never document text or
secret values. Include this relation in migration and backup/restore tests.

Collection creation and management UI explicitly offers Organization,
Shared or Restricted, with explanation of who can read and write. The
organization filter in the catalog can additionally show standalone records
without inventing a new organization. Existing detached rows have a distinct
label and an explicit reassignment/classification action. Search and
pagination must apply all authorization and scope filtering before the limit.

Classification or movement must require explicit confirmation of the access
change, a current revision, the custodian or source organization manager,
and destination manager permission for organization assignment. Changing
scope must never carry incompatible grants to the new domain. Restricted
documents remain restricted, with incompatible grants cleared rather than
silently made available. Confirm that the entire revision history and
attachments will follow the collection. A transition that would expose a
Vault reference from a different organization in current or historical
Markdown must fail closed rather than silently alter immutable revisions.
Vault disclosure always continues to require authorized document and
record context; standalone documents get no Vault reveal privilege.

## External credentials

A standalone document's visibility is not an MCP credential scope. Existing
organization-scoped credentials retain exactly their existing domain.
Integrations require an explicit independent outside-organizations permission
(#165), then the current collection/document ACL and read/write permissions
must be checked. Detached custody is not exposed through MCP unless explicitly
reclassified. No secret values or master-key material through MCP.

Do not expose a standalone endpoint via MCP until the new credential scope
model enforces the same rule for listing, search and direct IDs. Test
migration from old credentials for unchanged access.

## Acceptance

- Existing organization and detached records remain unchanged in access.
- Anonymous session, disabled accounts, other standalone custodians,
  unauthorized organization members, old scoped tokens and direct IDs
  cannot cross the respective visibility boundaries.
- Shared and restricted scope, explicit writer grants and revocation are
  exercised for list, search, documents, history, attachments, archive,
  templates, import/export, version conflicts and replay.
- Moves and scope changes require authorization and confirmation, preserve
  restricted document boundaries, audit scope changes and fail on incompatible
  Vault references, including those in history.
- Migrate and restore a non-empty existing database with all original
  privileges intact. Include local filters, RU/EN, dark/light and keyboard
  interactions in browser regression tests.

This is an implementation decision, not a claim that standalone collections
are already available or that the release gate has been passed.
