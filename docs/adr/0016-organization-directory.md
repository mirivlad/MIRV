# ADR 0016 — Organization reference data is independent of identity

Accepted. M.I.R.V. is an IT administration workspace, not a portal for
every employee. Local accounts and memberships express authentication and
authorization only. No account is automatically converted to an employee.

Employees, departments and physical locations are independent UUID records
in private mirv_dir. Employees need only a name; personnel number, position,
department, contact and notes are optional. Departments and locations may
have a same-kind parent; an employee may reference a department. All links
are optional and constrained to the same organization. No mandatory
building/floor/site hierarchy, no employee login, no implicit account link.

Owner/admin/editor can edit active organization records; viewer can read.
All writes are version checked and request-key protected. Archive retains
identity; active child records block parent archive. New links require active
parents and may not introduce cycles. Direct runtime table access is denied.
Audit records contain action and record ID, not employee contact data.

Organization purge integrates with ADR 0014: counts and record versions in
the impact snapshot, explicit deletion or transfer of the entire directory
into a private unassigned group owned by the initiating custodian. Reassignment
requires custodian rights and owner/admin of the destination; all identifiers
and internal links survive the merge. No automatic access to unassigned
records for instance admins. An account holding unassigned records cannot
be disabled until reassignment. Existing account and Runbooks ACLs remain.

Inventory will reference these stable IDs. User of equipment and accountable
person are independent optional employee references; physical location is
an independent optional location reference. No active asset implementation
is included in this migration. Future Inventory lifecycle must prevent
dangling references and participate in organization purge.
