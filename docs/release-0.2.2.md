# M.I.R.V. 0.2.2 — Organization directories

This release separates M.I.R.V. operator accounts and organization access
from employees recorded for future inventory management.

- Employees: independent records, no login or password. Optional personnel
  number, position, department, contacts and notes.
- Departments and physical locations: flat lists or optional parent hierarchy.
- Search, editing, archive and restore with stable UUIDs, tenant isolation,
  audit, optimistic concurrency and request-key protection.
- Organization deletion includes directory impact counts. Records can be
  deleted or retained as a private unassigned group and reassigned together.
- Russian and English account/access terminology updated; existing accounts,
  memberships and document permissions remain intact.

Database migration 015 adds the independent directory schema. Back up the
database and configuration first. Use the same image for app and migrate,
preserve the existing volumes and wait for migration success and readiness.
Do not downgrade by switching only the image tag.

Inventory asset assignment is planned, not included. Directory MCP tools
are not exposed yet. Existing Runbooks MCP authentication and functionality
are unchanged. External AI client interoperability and password change/reset
remain outstanding as documented in 0.2.
