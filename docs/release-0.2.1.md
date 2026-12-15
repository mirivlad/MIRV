# M.I.R.V. 0.2.1 — Runbooks usability

Runbooks now has separate collection catalog, document list, reader and editor screens. Existing documents open in reading mode; editing is an explicit action. Creation of collections remains a dialog, and rare administrative actions are grouped in menus. The editor uses the available workspace width and supports focus mode, with Escape to exit. Navigation and cancellation protect unsaved changes.

Search, active/archive views, localized templates, attachments, Mermaid, revision history, ACLs and ZIP import/export remain available. The list supports sorting the current page by title or date. The sidebar displays the actual build version instead of the obsolete Foundation preview label.

The database schema remains 014; no new migration is needed. Use the same image tag for app and migrate and back up the existing database before redeployment. MCP protocol and authorization are unchanged. Existing limitations of 0.2.0 remain, including pending real-client interoperability checks and unavailable password rotation routes.
