# M.I.R.V. 0.2 — Runbooks

The second milestone introduces a working, self-hosted infrastructure knowledge base. This is early-stage software, not a mature production release.

## New capabilities

- Collections and Markdown documents with visual/source/split/preview editing, full-text search, immutable revisions, and optimistic concurrency.
- File attachments, safe raster image previews, Mermaid diagrams on demand, built-in RU/EN and reusable document templates.
- Reversible collection/document archive, audited moves, and explicit permanent organization deletion with keep-unassigned or delete-local-records modes.
- Local user directory, organization membership roles and inherited collection/document ACLs.
- Portable single-document ZIP export and transactional import with new identifiers and remapped attachment links.
- REST API and eight Runbooks tools over MCP Streamable HTTP.
- Organization-scoped personal Bearer tokens and OAuth authorization code with PKCE S256, DCR, discovery, consent, rotating refresh tokens and revocation.

## Upgrade

Use the release Compose assets and the same image for app and migrate. Back up the existing PostgreSQL database and configuration first. Preserve the existing volumes, credentials and public origin. Recreate the one-shot migration service and wait for successful completion before the app becomes ready. Do not downgrade the database by switching the image alone. See deployment.md.

## Known limitations

- Real ChatGPT OAuth and LM Studio Bearer interoperability will be checked after the release; automated synthetic HTTP client tests cover both authorization paths.
- Password change/reset handlers are implemented but deliberately not exposed in 0.2 until dedicated integration tests and the management UI are complete. Local login, account creation, membership and account disable/enable remain available.
- No full collection/history export, individual attachment deletion or malware scanning.
- No Inventory, Vault/SSO, MirvMon links or other planned modules yet.
- No CIMD, confidential OAuth clients, MFA or account recovery.

See docs/runbooks.md and docs/mcp.md for details.
