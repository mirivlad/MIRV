# Organization directories

Use Workspace → Directories or the Directories action on an organization.
Select Employees, Departments or Locations. The account directory and
Organization access tab are for M.I.R.V. operators only.

Employees are non-login records; only a name is required. All three lists
have active/archive views, search, pagination and create/edit dialogs.
Departments and locations can be flat or hierarchical. Archived records
are read-only until restored; archive preserves their identifiers.
An active dependent record must be moved or archived before its parent
can be archived. A parent must be active before restoring a child.

Owners, admins and editors manage reference data; viewers can read it.
The same organization boundary applies to searches, parent selections and
direct API requests. Contact information is optional and should be limited
to necessary operational information.

## API

- GET /api/v1/directory?org=UUID&kind=staff|department|location&archived=0|1&q=&offset=
- POST /api/v1/directory/write: org_id, kind, action (create/update/archive/restore),
  request_key, version (0 for creation), id (existing records), name, code,
  parent_id, position, contact, notes. Only staff supports position/contact.
  For archive/restore provide no editable fields.
- GET /api/v1/directory/unassigned: groups held by the current custodian.
- GET /api/v1/directory?book=UUID&kind=...: read a detached group.
- POST /api/v1/directory/assign: book_id, org_id. Assigns the entire group;
  existing destination records are retained, all moved UUIDs and links preserved.

All mutation endpoints require browser session and CSRF. Directory APIs are
not exposed as MCP tools yet. The organization purge impact endpoint includes
staff/departments/locations counts and their versions. Organization archive
blocks access; permanent detach preserves a private read-only group and
permanent delete removes the local directory records. System accounts are
unaffected. See ADR 0016.

## All organizations

The directory is also the organization management workspace. The organization filter
is local to this module; the global header no longer changes organization scope.
In the **All organizations** view, the server lists records of active organizations
where the current user has membership, paginating after authorization. Detached
books are still explicitly selected and restricted to their custodian. To create
a record in all mode, choose a writable organization in the dialog; parent lookup
and the mutation use that same organization. Switching organization clears the
selected parent.

The authenticated browser API supports `GET /api/v1/directory?all=1&kind=staff`
(and `department`, `location`), with the existing `q`, `archived` and `offset`
parameters. All mode is mutually exclusive with `org` and `book`. Each item now
includes its `org_id` (null for a detached book). Write API and audit semantics
are unchanged.
