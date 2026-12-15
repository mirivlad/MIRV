# Foundation preview

First interactive preview for testing deployment, navigation and design. Not intended for production data.

- Embedded React workspace with local authentication, organization selection, creation and search.
- RU/EN, light/dark themes, responsive layout, logo/favicon and build metadata.
- PostgreSQL migrations, isolated runtime role, RLS and organization audit.
- Docker Compose/Portainer Standalone stack, two persistent services and a one-shot migration job.

Use the release's compose.yaml and env.example. Set two distinct strong database passwords and the exact MIRV_PUBLIC_ORIGIN. For local evaluation bind to loopback; for remote evaluation use a trusted HTTPS reverse proxy. Create the first administrator via the documented bootstrap command on the host. See deployment.md.

Runbooks, inventory, Vault, external integrations, user management, MFA, recovery, and MCP are not implemented in this preview. Do not use real client infrastructure data. This is a prerelease for UX feedback, not a stable release.

## Organization management update
- The top selector defaults to all organizations and resets after creation. The organization directory is independent of it.
- Edit names; delete moves the selected organization to the archive, where the owner can restore it. Existing duplicates are preserved on upgrade. New active names are checked case-insensitively; restore conflicts are rejected.
- The release publishes both its version tag and `latest` (same image). For Portainer, use `ghcr.io/mirivlad/mirv:latest` for both app and migrate, pull and redeploy the stack while keeping volumes and environment. Back up first. Schema changes are forward-only; reverting an image alone is not a database rollback.

## Permanent organization deletion
- Archived organizations can be permanently deleted by an owner.
- Choose keep cards unassigned or delete local cards, then explicitly confirm.
- In this Foundation preview there are no asset/document cards to process. The
  organization and memberships are removed; user accounts, minimal audit and
  external systems remain untouched. Future module semantics are specified in
  ADR 0014; unknown dependencies block deletion.
