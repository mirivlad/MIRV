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
